package tpm2

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// heldCloser holds its first Close until it is let go.
type heldCloser struct {
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func newHeldCloser() *heldCloser {
	return &heldCloser{entered: make(chan struct{}), release: make(chan struct{})}
}

func (c *heldCloser) Close() error {
	c.once.Do(func() {
		close(c.entered)
		<-c.release
	})
	return nil
}

// runHeld starts Close, waits until it is held, starts an install beside it,
// gives the install a moment to get in between, lets Close go and waits for
// both.
func runHeld(t *testing.T, tpm *TPM2, entered <-chan struct{}, release chan<- struct{}, install func() error) {
	t.Helper()
	closed, installed := make(chan error, 1), make(chan error, 1)
	go func() { closed <- tpm.Close() }()
	<-entered
	go func() { installed <- install() }()
	select {
	case err := <-installed:
		installed <- err
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	require.NoError(t, <-closed)
	require.NoError(t, <-installed)
}

// TestClose_LeavesWhatOpenInstalled: a transport installed while Close ends the
// old one keeps its connection and its simulator, and they stay open.
func TestClose_LeavesWhatOpenInstalled(t *testing.T) {
	old := newHeldCloser()
	tpm := bareTPM(fullProfileDevice())
	tpm.conn = old
	conn, sim := &closeRecorder{}, &fakeSimulator{}

	runHeld(t, tpm, old.entered, old.release, func() error {
		return tpm.installTransport(serialise(fullProfileDevice()), sim, conn, nil)
	})

	assert.False(t, conn.closed.Load(), "Close closed the new connection")
	assert.False(t, sim.closed, "Close closed the new simulator")
	assert.Same(t, conn, tpm.conn)
	assert.Same(t, sim, tpm.simulator)
	_, err := tpm.Capabilities()
	assert.NoError(t, err)
}

// TestClose_FlushesTheTransportItDetaches: Close flushes the objects on the TPM
// it listed them on, and a TPM installed meanwhile gets no command of it and is
// not detached.
func TestClose_FlushesTheTransportItDetaches(t *testing.T) {
	old, fresh := fullProfileDevice(), fullProfileDevice()
	old.loaded = []tpm2.TPMHandle{profileTestKeyHandle}
	fresh.loaded = []tpm2.TPMHandle{profileTestKeyHandle}
	entered, release := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	tpm := bareTPM(&hookedDevice{TPM: old, before: func(tpm2.TPMCC) {
		if !held.Swap(true) {
			close(entered)
			<-release
		}
	}})

	runHeld(t, tpm, entered, release, func() error {
		return tpm.installTransport(serialise(fresh), nil, nil, nil)
	})

	assert.Empty(t, old.loaded, "an object was left in the TPM Close detached")
	assert.Empty(t, fresh.sent, "Close sent a command to the new TPM")
	_, err := tpm.Capabilities()
	assert.NoError(t, err, "Close detached the new transport")
}

// TestClose_AlongsideOpen: whichever of Close and an install ends last, the
// TPM2 has a transport and its open connection, or neither.
func TestClose_AlongsideOpen(t *testing.T) {
	tpm := bareTPM(&rcTransport{})
	tpm.conn = &closeRecorder{}
	for range 200 {
		var wg sync.WaitGroup
		conn := &closeRecorder{}
		var inner transport.TPM = &rcTransport{}
		wg.Go(func() { assert.NoError(t, tpm.Close()) })
		wg.Go(func() { assert.NoError(t, tpm.installTransport(inner, nil, conn, nil)) })
		wg.Wait()

		if currentTransport(tpm) == nil {
			require.Nil(t, tpm.conn)
			require.True(t, conn.closed.Load(), "the connection Close ended is open")
			continue
		}
		require.Same(t, conn, tpm.conn)
		require.False(t, conn.closed.Load(), "the connection in use is closed")
	}
}
