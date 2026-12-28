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
