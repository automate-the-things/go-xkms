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
	"encoding/binary"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/require"
)

// currentTransport returns the transport commands reach now, through the
// TPM's live transport.
func currentTransport(tpm *TPM2) transport.TPM {
	t, release := tpm.pinTransport()
	defer release()
	return t
}

// rcTransport answers every command with a bare response header carrying
// rc: TPM_RC_SUCCESS answers TPM2_TestParms "supported", any other code
// "not supported". gate, when set, holds each command until it is closed.
type rcTransport struct {
	rc      uint32
	entered chan struct{}
	gate    chan struct{}
}

func (r *rcTransport) Send([]byte) ([]byte, error) {
	if r.entered != nil {
		select {
		case r.entered <- struct{}{}:
		default:
		}
	}
	if r.gate != nil {
		<-r.gate
	}
	rsp := make([]byte, 10)
	binary.BigEndian.PutUint16(rsp[0:2], 0x8001) // TPM_ST_NO_SESSIONS
	binary.BigEndian.PutUint32(rsp[2:6], 10)
	binary.BigEndian.PutUint32(rsp[6:10], r.rc)
	return rsp, nil
}

// closeRecorder records that the connection it stands for was closed.
type closeRecorder struct{ closed atomic.Bool }

func (c *closeRecorder) Close() error {
	c.closed.Store(true)
	return nil
}

func bareTPM(t transport.TPM) *TPM2 {
	return &TPM2{config: &Config{}, logger: slog.New(slog.DiscardHandler), transport: liveTransportFor(t)}
}

// TestInstallTransport_WaitsForThePinnedOperation: a transport replacement
// waits for the operation that pinned the old transport, and closes the old
// connection only after it finished (#3348).
func TestInstallTransport_WaitsForThePinnedOperation(t *testing.T) {
	old := &rcTransport{entered: make(chan struct{}, 1), gate: make(chan struct{})}
	oldConn := &closeRecorder{}
	tpm := bareTPM(old)
	tpm.conn = oldConn

	probed := make(chan []int, 1)
	go func() { probed <- tpm.SupportedRSAKeyBits() }()
	<-old.entered

	installed := make(chan error, 1)
	go func() { installed <- tpm.installTransport(&rcTransport{}, nil, nil, nil) }()
	select {
	case <-installed:
		t.Fatal("the transport was replaced while an operation was using it")
	case <-time.After(100 * time.Millisecond):
	}
	require.False(t, oldConn.closed.Load(), "the old connection was closed under an operation in flight")

	close(old.gate)
	require.Len(t, <-probed, len(definedRSAKeyBits), "the pinned operation finished on the old TPM")
	require.NoError(t, <-installed)
	require.True(t, oldConn.closed.Load(), "the replaced connection is closed once its users are done")
}

// TestInstallTransport_ConcurrentOperationsNeverMixTwoTPMs: replacements
// running alongside capability probes never yield an answer combining two
// TPMs: one TPM accepts every RSA size, the other none, and every answer is
// all or nothing. Run under -race it also proves the swap is synchronised
// with the commands (#3348).
func TestInstallTransport_ConcurrentOperationsNeverMixTwoTPMs(t *testing.T) {
	all, none := &rcTransport{}, &rcTransport{rc: 0x101}
	tpm := bareTPM(all)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				got := len(tpm.SupportedRSAKeyBits())
				if got != 0 && got != len(definedRSAKeyBits) {
					t.Errorf("SupportedRSAKeyBits combined two TPMs: %d sizes", got)
					return
				}
				_, _, _ = tpm.ReadHandle(0x81000001)
			}
		}()
	}
	for i := range 200 {
		next := transport.TPM(all)
		if i%2 == 0 {
			next = none
		}
		require.NoError(t, tpm.installTransport(next, nil, nil, nil))
	}
	close(stop)
	wg.Wait()
}
