// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package tpm2

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/require"
)

// sendFunc is a transport that answers with a function.
type sendFunc func(cmd []byte) ([]byte, error)

func (f sendFunc) Send(cmd []byte) ([]byte, error) { return f(cmd) }

// closeFunc is a connection closed by a function.
type closeFunc func() error

func (f closeFunc) Close() error { return f() }

// waitForWriter returns once a writer waits for mu, which its caller knows to
// be held for reading. It fails the test when done is closed first.
func waitForWriter(t *testing.T, mu *sync.RWMutex, done <-chan struct{}) {
	t.Helper()
	// A reader gets the lock until a writer waits for it.
	for mu.TryRLock() {
		mu.RUnlock()
		select {
		case <-done:
			t.Fatal("the writer did not wait for the reader")
		default:
			runtime.Gosched()
		}
	}
}

// TestClose_WaitsForTheCommandInFlight: a close that comes while a command is
// under way closes the connection after the answer, and lets no command start
// while it does.
func TestClose_WaitsForTheCommandInFlight(t *testing.T) {
	entered, gate := make(chan struct{}), make(chan struct{})
	refused := &rcTransport{rc: 0x101}
	answered := make(chan error, 1)
	live := &liveTransport{}
	var commands atomic.Int32
	var finished atomic.Bool
	live.inner = sendFunc(func(cmd []byte) ([]byte, error) {
		if commands.Add(1) == 1 {
			// The close's own command, which looks for objects to flush:
			// another one is under way by the time it is answered.
			go func() {
				_, err := live.Send(cmd)
				answered <- err
			}()
			<-entered
			return refused.Send(cmd)
		}
		close(entered)
		<-gate
		finished.Store(true)
		return refused.Send(cmd)
	})
	tpm := bareTPM(nil)
	tpm.transport = live
	var midCommand, commandsMayStart bool
	tpm.conn = closeFunc(func() error {
		midCommand = !finished.Load()
		if commandsMayStart = live.mu.TryRLock(); commandsMayStart {
			live.mu.RUnlock()
		}
		return nil
	})

	var closeErr error
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		closeErr = tpm.Close()
	}()
	<-entered
	waitForWriter(t, &live.mu, closed)
	close(gate)
	<-closed
	require.NoError(t, closeErr)
	require.NoError(t, <-answered)
	require.False(t, midCommand, "the connection was closed under a command")
	require.False(t, commandsMayStart, "a command could start while the connection was closed")
}

// TestClose_LeavesNoTransport: after Close a command fails with
// ErrTransportNotInitialized, for the TPM and for a holder of its transport,
// and every check for a transport says there is none. That holds for a
// transport the caller supplied, which Close does not close.
func TestClose_LeavesNoTransport(t *testing.T) {
	for name, caller := range map[string]bool{"own transport": false, "transport of the caller": true} {
		t.Run(name, func(t *testing.T) {
			sent := 0
			tpm := bareTPM(sendFunc(func(cmd []byte) ([]byte, error) {
				sent++
				return (&rcTransport{rc: 0x101}).Send(cmd)
			}))
			conn := &closeRecorder{}
			if !caller {
				tpm.conn = conn
			}
			tpm.callerTransport = caller
			held := tpm.Transport()
			require.True(t, tpm.CanSeal())

			require.NoError(t, tpm.Close())
			require.Equal(t, !caller, conn.closed.Load())
			sent = 0
			for holder, tr := range map[string]transport.TPM{"held": held, "current": tpm.Transport()} {
				require.NotNil(t, tr, holder)
				_, err := tr.Send(nil)
				require.ErrorIs(t, err, ErrTransportNotInitialized, holder)
			}
			_, _, err := tpm.ReadHandle(0x81000001)
			require.ErrorIs(t, err, ErrTransportNotInitialized)
			require.ErrorIs(t, tpm.DictionaryAttackLockoutReset(nil), ErrTransportNotInitialized)
			require.ErrorIs(t, tpm.Install(nil, nil), ErrInstallTransportNotInitialized)
			require.False(t, tpm.CanSeal())
			require.Zero(t, sent, "a command reached the transport after the close")
			require.NoError(t, tpm.Close(), "a second close")
		})
	}
}

// TestClose_OpenOpensAgain: a TPM opened again after Close answers through
// the transport its holders already have.
func TestClose_OpenOpensAgain(t *testing.T) {
	tpm := bareTPM(&rcTransport{rc: 0x101})
	held := tpm.Transport()
	require.NoError(t, tpm.Close())
	_, err := held.Send(nil)
	require.ErrorIs(t, err, ErrTransportNotInitialized)

	require.NoError(t, tpm.installTransport(&rcTransport{}, nil, nil, nil))
	require.True(t, tpm.CanSeal())
	_, err = held.Send(nil)
	require.NoError(t, err)
}

// TestOpen_RebindFailureIsTyped: an open whose new TPM does not answer the
// read of the SRK has replaced the transport. Its error says that the key
// store is not bound, names the cause, and the store binds on its next use.
func TestOpen_RebindFailureIsTyped(t *testing.T) {
	h := newEnrollHarness(t)
	pks := enrolledStore(t, h, "operator-pin")
	next := &failingSend{inner: currentTransport(h.TPM), fails: 1}

	err := h.TPM.installTransport(next, h.TPM.simulator, h.TPM.conn, h.TPM.device)
	require.ErrorIs(t, err, ErrPlatformKeyStoreNotInitialized)
	require.ErrorContains(t, err, "tpm i/o fault")
	require.Same(t, next, currentTransport(h.TPM), "the transport was not replaced")

	require.NoError(t, pks.VerifyAuth("operator-pin"), "the store does not bind on its next use")
	require.True(t, pks.IsAuthReady())
}

// TestHold_OpenAndCloseWait: while the transport is held an open and a close
// of the TPM wait, and the commands of the holder still reach the TPM it
// began with. That holds for a TPM that runs over the transport of another
// one too.
func TestHold_OpenAndCloseWait(t *testing.T) {
	for change, run := range map[string]func(*TPM2) error{
		"open":  func(tpm *TPM2) error { return tpm.installTransport(&rcTransport{}, nil, nil, nil) },
		"close": (*TPM2).Close,
	} {
		for _, over := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, over another TPM %v", change, over), func(t *testing.T) {
				sent := 0
				tpm := bareTPM(sendFunc(func(cmd []byte) ([]byte, error) {
					sent++
					return (&rcTransport{rc: 0x101}).Send(cmd)
				}))
				conn := &closeRecorder{}
				tpm.conn = conn
				held := tpm.wrapTransport()
				user := tpm
				if over {
					user = bareTPM(held)
				}

				release := user.wrapTransport().Hold()
				var runErr error
				done := make(chan struct{})
				go func() {
					defer close(done)
					runErr = run(tpm)
				}()
				waitForWriter(t, &held.hold, done)
				for range 3 {
					_, err := user.Transport().Send(nil)
					require.NoError(t, err)
				}
				require.Equal(t, 3, sent, "a command of the holder reached another transport")
				require.False(t, conn.closed.Load(), "the held connection was closed")

				release()
				<-done
				require.NoError(t, runErr)
				require.True(t, conn.closed.Load())
			})
		}
	}
}
