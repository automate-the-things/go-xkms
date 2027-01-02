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

package cloudidentity

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

var (
	errGone   = errors.New("key gone")
	errOutage = errors.New("outage")
)

// newRefreshingSource returns a source that bridges errOutage alone and holds
// token-1-a, due for a refresh. Each exchange after the first takes a second
// and ends with *failure, or with the end of its caller's context.
func newRefreshingSource(t *testing.T, failure *error) Source {
	t.Helper()
	s := newCachingSource(&fakeSource{answer: func(ctx context.Context, n int, scope string) (*Credential, error) {
		if n == 1 {
			return issue(n, scope), nil
		}
		select {
		case <-time.After(time.Second):
			return nil, *failure
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}, margin, func(err error) bool { return errors.Is(err, errOutage) })
	wantToken(t, s, "a", "token-1-a")
	time.Sleep(lifetime - margin)
	return s
}

// giveUpRefresh asks s with a context that ends during the exchange.
func giveUpRefresh(t *testing.T, s Source) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second/2)
	defer cancel()
	if cred, err := s.Credential(ctx, "a"); cred != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, %v, want the caller's deadline", cred, err)
	}
}

// A caller that gives up must not hand the held credential to one that waits:
// the key can be gone.
func TestCachingSource_RefreshGivenUp_WaiterAsksAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errGone
		s := newRefreshingSource(t, &failure)
		var wg sync.WaitGroup
		wg.Go(func() { giveUpRefresh(t, s) })
		synctest.Wait()
		wg.Go(func() {
			if cred, err := s.Credential(t.Context(), "a"); cred != nil || !errors.Is(err, errGone) {
				t.Errorf("got %v, %v, want %v", cred, err, errGone)
			}
		})
		wg.Wait()
	})
}

func TestCachingSource_RefreshGivenUp_KeepsHeldCredential(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errOutage
		s := newRefreshingSource(t, &failure)
		giveUpRefresh(t, s)
		wantToken(t, s, "a", "token-1-a")
	})
}

// The caller's context ends during the exchange, but the source still has its
// answer. That answer is for the waiters too.
func TestCachingSource_AnswerAfterCallerGaveUp_ReachesWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &fakeSource{answer: func(_ context.Context, n int, scope string) (*Credential, error) {
			if n == 2 {
				time.Sleep(time.Second)
				return nil, errGone
			}
			return issue(n, scope), nil
		}}
		s := newCachingSource(source, margin, func(err error) bool { return errors.Is(err, errOutage) })
		wantToken(t, s, "a", "token-1-a")
		time.Sleep(lifetime - margin)

		ask := func(ctx context.Context) {
			if cred, err := s.Credential(ctx, "a"); cred != nil || !errors.Is(err, errGone) {
				t.Errorf("got %v, %v, want %v", cred, err, errGone)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second/2)
		defer cancel()
		var wg sync.WaitGroup
		wg.Go(func() { ask(ctx) })
		synctest.Wait()
		wg.Go(func() { ask(t.Context()) })
		wg.Wait()
		if n := source.calls.Load(); n != 2 {
			t.Errorf("exchanges = %d, want 2", n)
		}
	})
}

// net/http fails a request with the cause of its context's end, which can be
// any error.
func TestCachingSource_RefreshGivenUpWithCause_WaiterAsksAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		errStopped := errors.New("stopped")
		s := newCachingSource(&fakeSource{answer: func(ctx context.Context, n int, scope string) (*Credential, error) {
			select {
			case <-time.After(time.Second):
				return issue(n, scope), nil
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			}
		}}, margin, func(error) bool { return false })

		ctx, cancel := context.WithCancelCause(t.Context())
		var wg sync.WaitGroup
		wg.Go(func() {
			if cred, err := s.Credential(ctx, "a"); cred != nil || !errors.Is(err, errStopped) {
				t.Errorf("got %v, %v, want %v", cred, err, errStopped)
			}
		})
		synctest.Wait()
		wg.Go(func() { wantToken(t, s, "a", "token-2-a") })
		synctest.Wait()
		cancel(errStopped)
		wg.Wait()
	})
}

// Two callers share a failed refresh, and the held credential expires between
// them. The source decides whether the first gets it; the second never does.
func TestCachingSource_RefreshFailed_LateCallerGetsFailure(t *testing.T) {
	tests := []struct {
		name    string
		failure error
		first   string // the token the first caller gets; "": the failure
	}{
		{name: "failure not bridged", failure: errGone},
		{name: "failure bridged", failure: errOutage, first: "token-1-a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newRefreshingSource(t, &tt.failure).(*cachingSource)
				time.Sleep(margin - 2*time.Second) // the exchange takes one of the two

				// Two callers share the exchange and take its outcome by hand.
				ex := &exchange{done: make(chan struct{}), refs: 2}
				s.inFlight["a"] = ex
				s.run(t.Context(), "a", ex)

				cred, abandoned, err := s.take(ex)
				switch {
				case abandoned:
					t.Error("first caller: got an abandoned exchange")
				case tt.first == "" && (cred != nil || !errors.Is(err, tt.failure)):
					t.Errorf("first caller: got %v, %v, want %v", cred, err, tt.failure)
				case tt.first != "" && (err != nil || cred == nil || string(cred.Token) != tt.first):
					t.Errorf("first caller: got %v, %v, want %s", cred, err, tt.first)
				}

				time.Sleep(time.Second)
				if cred, abandoned, err := s.take(ex); cred != nil || abandoned || !errors.Is(err, tt.failure) {
					t.Errorf("late caller: got %v, %t, %v, want %v", cred, abandoned, err, tt.failure)
				}
			})
		})
	}
}
