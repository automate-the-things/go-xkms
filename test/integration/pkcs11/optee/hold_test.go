package optee

// This file has no build tag: it needs no token, so the ordinary unit tests
// run it.

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// holdAll checks out size sessions, each in a worker of its own, and calls
// use with each once all of them are held at the same time. When a checkout
// fails, or limit passes first, it calls use for none. It reports each error
// from the calling goroutine, the first before it waits for the workers, and
// returns only after every worker has ended. The result says whether all
// sessions were held at once.
func holdAll[S any](size int, limit time.Duration, checkout func(func(S) error) error, use func(S) error, report func(error)) bool {
	var (
		wg     sync.WaitGroup
		held   = make(chan struct{}, size)
		letGo  = make(chan struct{})
		errs   = make(chan error, size)
		failed atomic.Bool // set before letGo closes
	)
	for range size {
		wg.Go(func() {
			errs <- checkout(func(session S) error {
				held <- struct{}{}
				<-letGo
				if failed.Load() {
					return nil
				}
				return use(session)
			})
		})
	}

	deadline := time.After(limit)
	for n := range size {
		select {
		case <-held:
			continue
		case err := <-errs:
			report(fmt.Errorf("a session failed while %d were held: %w", n, err))
		case <-deadline:
			report(fmt.Errorf("%d of %d sessions could be held at once", n, size))
		}
		failed.Store(true)
		break
	}
	close(letGo)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			report(err)
		}
	}
	return !failed.Load()
}

func TestHoldAll_UsesEverySessionOnceAllAreHeld(t *testing.T) {
	const size = 3
	var (
		next, holding atomic.Int32
		mu            sync.Mutex
		used          []int32
	)
	checkout := func(fn func(int32) error) error {
		holding.Add(1)
		return fn(next.Add(1))
	}
	use := func(session int32) error {
		if n := holding.Load(); n != size {
			return fmt.Errorf("session %d used while %d were held", session, n)
		}
		mu.Lock()
		defer mu.Unlock()
		used = append(used, session)
		return nil
	}
	if !holdAll(size, time.Minute, checkout, use, func(err error) { t.Error(err) }) {
		t.Error("holdAll says the sessions were not all held")
	}
	slices.Sort(used)
	if !slices.Equal(used, []int32{1, 2, 3}) {
		t.Errorf("used sessions %v, want 1, 2 and 3", used)
	}
}

func TestHoldAll_JoinsTheHolderAfterAFailedCheckout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			errCheckout = errors.New("no session")
			calls       atomic.Int32
			holding     = make(chan struct{})
			end         = make(chan struct{})
			result      = make(chan bool, 1)
			reported    []error
		)
		// The first worker holds a session and is slow to give it back; the
		// second one's checkout fails while it does.
		checkout := func(fn func(int) error) error {
			if calls.Add(1) > 1 {
				<-holding
				return errCheckout
			}
			err := fn(1)
			<-end
			return err
		}
		held := func(fn func(int) error) error {
			return checkout(func(session int) error {
				close(holding)
				return fn(session)
			})
		}
		use := func(int) error {
			t.Error("a session was used although a checkout failed")
			return nil
		}
		go func() {
			result <- holdAll(2, time.Minute, held, use, func(err error) { reported = append(reported, err) })
		}()

		// Every goroutine is blocked now: the holder on end, and holdAll on it.
		synctest.Wait()
		if len(reported) != 1 || !errors.Is(reported[0], errCheckout) {
			t.Errorf("reported %v before the wait, want the failed checkout", reported)
		}
		select {
		case <-result:
			t.Error("holdAll returned while a worker still held a session")
			close(end)
			return
		default:
		}
		close(end)
		if <-result {
			t.Error("holdAll says all sessions were held")
		}
	})
}

func TestHoldAll_GivesUpAtTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A pool of one session for two workers.
		pool := make(chan int, 1)
		pool <- 1
		checkout := func(fn func(int) error) error {
			session := <-pool
			defer func() { pool <- session }()
			return fn(session)
		}
		use := func(int) error {
			t.Error("a session was used although not all were held")
			return nil
		}
		var reported []error
		if holdAll(2, time.Minute, checkout, use, func(err error) { reported = append(reported, err) }) {
			t.Error("holdAll says all sessions were held")
		}
		if len(reported) != 1 || reported[0].Error() != "1 of 2 sessions could be held at once" {
			t.Errorf("reported %v, want the limit", reported)
		}
	})
}
