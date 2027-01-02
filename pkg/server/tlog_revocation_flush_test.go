package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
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

// TestNextRevocationLogRetry checks that the wait doubles from one minute and
// stays at 15 minutes.
func TestNextRevocationLogRetry(t *testing.T) {
	wait := defaultRevocationLogRetryInterval
	for i, minutes := range []time.Duration{1, 2, 4, 8, 15, 15} {
		require.Equal(t, minutes*time.Minute, wait, "wait %d", i+1)
		wait = nextRevocationLogRetry(wait)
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

// clockedRevocationFlusher is a revocationFlusher that records when each flush
// reaches it.
type clockedRevocationFlusher struct {
	revocationFlusher
	at []time.Time
}

func (f *clockedRevocationFlusher) FlushPendingRevocations(ctx context.Context) error {
	f.at = append(f.at, time.Now())
	return f.revocationFlusher.FlushPendingRevocations(ctx)
}

// waits returns the time between each flush and the one before it.
func (f *clockedRevocationFlusher) waits() []time.Duration {
	var waits []time.Duration
	for i := 1; i < len(f.at); i++ {
		waits = append(waits, f.at[i].Sub(f.at[i-1]))
	}
	return waits
}

// TestFlushPendingRevocations_WaitGrows holds the worker to its schedule on a
// fake clock: each failed try doubles the wait up to 15 minutes, from the
// default or the configured first wait, and no try follows the one that
// succeeds.
func TestFlushPendingRevocations_WaitGrows(t *testing.T) {
	for name, tc := range map[string]struct {
		first time.Duration
		want  []time.Duration
	}{
		"default first wait": {
			want: []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute},
		},
		"configured first wait": {
			first: 10 * time.Minute,
			want:  []time.Duration{10 * time.Minute, 15 * time.Minute, 15 * time.Minute},
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newMinimalServer(t, &config.Config{})
				s.revocationLogRetryInterval = tc.first
				// The last wait ends in the try that succeeds.
				f := &clockedRevocationFlusher{revocationFlusher: revocationFlusher{failures: int32(len(tc.want))}}
				s.flushPendingRevocations(f)

				// A day is far longer than the whole schedule, so a try after
				// the successful one would be recorded too.
				time.Sleep(24 * time.Hour)
				synctest.Wait()
				require.Equal(t, tc.want, f.waits())
				s.wg.Wait()
			})
		})
	}
}

// TestFlushPendingRevocations_StopsDuringGrownWait stops the server between
// the second and the third try: the worker ends then, not when the two-minute
// wait is over, and does not try again.
func TestFlushPendingRevocations_StopsDuringGrownWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMinimalServer(t, &config.Config{})
		f := &clockedRevocationFlusher{revocationFlusher: revocationFlusher{failures: 5}}
		start := time.Now()
		s.flushPendingRevocations(f)

		const stop = 90 * time.Second
		time.Sleep(stop)
		synctest.Wait()
		require.Equal(t, []time.Duration{time.Minute}, f.waits(), "tries before the stop")
		s.cancel()
		s.wg.Wait()
		require.Equal(t, stop, time.Since(start), "the worker waited for the timer")

		time.Sleep(time.Hour)
		synctest.Wait()
		require.Len(t, f.at, 2, "the worker tried again after the stop")
	})
}
