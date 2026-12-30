package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// revocationFlusher fails its first failures flushes.
type revocationFlusher struct {
	failures int32
	calls    atomic.Int32
}

func (f *revocationFlusher) FlushPendingRevocations(context.Context) error {
	if f.calls.Add(1) <= f.failures {
		return errors.New("log not up yet")
	}
	return nil
}

// TestFlushPendingRevocations_RetriesUntilLogged checks that a flush the log
// does not take at start is retried until it succeeds and not after that; a
// flush that succeeds at once is not repeated.
func TestFlushPendingRevocations_RetriesUntilLogged(t *testing.T) {
	for name, failures := range map[string]int32{"log not up yet": 2, "log up": 0} {
		t.Run(name, func(t *testing.T) {
			s := newMinimalServer(t, &config.Config{})
			s.revocationLogRetryInterval = time.Millisecond
			f := &revocationFlusher{failures: failures}
			s.flushPendingRevocations(f)

			ended := make(chan struct{})
			go func() { s.wg.Wait(); close(ended) }()
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the worker did not end once the entries were logged")
			}
			require.Equal(t, failures+1, f.calls.Load())
		})
	}
}

// TestFlushPendingRevocations_StopsOnShutdown checks that the retry ends with
// the server while the log still refuses, at the default interval too.
func TestFlushPendingRevocations_StopsOnShutdown(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	f := &revocationFlusher{failures: 1 << 30}
	s.flushPendingRevocations(f)
	s.cancel()
	ended := make(chan struct{})
	go func() { s.wg.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker outlived the server")
	}
	require.Equal(t, int32(1), f.calls.Load(), "the first try is made before the call returns")
}
