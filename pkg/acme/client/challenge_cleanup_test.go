// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/acme"

	http01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/http-01"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// cleanupTestAuthz is a pending dns-01 authorization for example.com.
func cleanupTestAuthz() *acme.Authorization {
	return &acme.Authorization{
		Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
		Challenges: []*acme.Challenge{{Type: "dns-01", Status: acme.StatusPending, Token: "test-token"}},
	}
}

// checkCleanupContext returns an error unless ctx is one a cleanup can work
// with: still running, and with the 30 seconds a cleanup is given.
func checkCleanupContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("the cleanup context has ended: %w", err)
	}
	deadline, bounded := ctx.Deadline()
	if !bounded {
		return errors.New("the cleanup context has no deadline")
	}
	if left := time.Until(deadline); left > 30*time.Second || left < 20*time.Second {
		return fmt.Errorf("the cleanup context ends in %v, want 30s", left)
	}
	return nil
}

// refuseAccept makes the ACME server answer 403 when client accepts a
// challenge of an orderTestServer.
func refuseAccept(client *Client) {
	client.client.HTTPClient.Transport = &refusingTransport{next: client.client.HTTPClient.Transport, prefix: "/chall/"}
}

// refusingTransport answers 403 for paths under prefix and passes everything
// else on.
type refusingTransport struct {
	next   http.RoundTripper
	prefix string
}

func (r *refusingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.HasPrefix(req.URL.Path, r.prefix) {
		return r.next.RoundTrip(req)
	}
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return &http.Response{
		StatusCode: http.StatusForbidden,
		Status:     "403 Forbidden",
		Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:  http.Header{"Content-Type": {"application/problem+json"}},
		Body:    io.NopCloser(strings.NewReader(`{"type":"urn:ietf:params:acme:error:unauthorized","detail":"refused"}`)),
		Request: req,
	}, nil
}

// TestSolveWithCleanup_SolveFails: a solver that fails may have set something
// up already, so it is cleaned up too, even when the caller's context ended.
func TestSolveWithCleanup_SolveFails(t *testing.T) {
	solveErr := errors.New("solve failed")
	afterSolve := func(context.Context, *acme.Challenge) error {
		t.Error("afterSolve ran although solving failed")
		return nil
	}

	// setUp returns a resolver whose solver ends the caller's context and fails.
	setUp := func(t *testing.T) (context.Context, *ChallengeResolver, *mockSolver) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		solver := newMockSolver("dns-01")
		solver.solveFunc = func(context.Context, string, *acme.Challenge, string) error {
			cancel()
			return solveErr
		}
		solver.cleanupFunc = func(ctx context.Context, _ string, _ *acme.Challenge) error {
			return checkCleanupContext(ctx)
		}
		resolver := NewChallengeResolver()
		if err := resolver.RegisterSolver(solver); err != nil {
			t.Fatal(err)
		}
		return ctx, resolver, solver
	}

	t.Run("SolveWithCleanup", func(t *testing.T) {
		ctx, resolver, solver := setUp(t)
		err := resolver.SolveWithCleanup(ctx, cleanupTestAuthz(), "keyAuth", afterSolve)
		if !errors.Is(err, solveErr) {
			t.Errorf("err = %v, want the solver's error", err)
		}
		if errors.Is(err, ErrChallengeCleanupFailed) {
			t.Errorf("the cleanup failed: %v", err)
		}
		if !solver.wasCleanupCalled() {
			t.Error("the challenge was not cleaned up")
		}
	})

	t.Run("Solve", func(t *testing.T) {
		ctx, resolver, solver := setUp(t)
		challenge, err := resolver.Solve(ctx, cleanupTestAuthz(), "keyAuth")
		if !errors.Is(err, solveErr) || errors.Is(err, ErrChallengeCleanupFailed) {
			t.Errorf("err = %v, want only the solver's error", err)
		}
		if challenge != nil {
			t.Error("a failed Solve returned a challenge")
		}
		if !solver.wasCleanupCalled() {
			t.Error("the challenge was not cleaned up")
		}
	})

	t.Run("a cleanup failure is reported beside the solver's error", func(t *testing.T) {
		ctx, resolver, solver := setUp(t)
		cleanupErr := errors.New("cleanup failed")
		solver.cleanupFunc = func(context.Context, string, *acme.Challenge) error { return cleanupErr }
		err := resolver.SolveWithCleanup(ctx, cleanupTestAuthz(), "keyAuth", afterSolve)
		for _, want := range []error{solveErr, cleanupErr, ErrChallengeCleanupFailed} {
			if !errors.Is(err, want) {
				t.Errorf("err = %v, want it to match %v", err, want)
			}
		}
	})
}

// TestSolveWithCleanup_ResolverClosed: closing the resolver while a challenge
// is in use does not stop that challenge from being cleaned up.
func TestSolveWithCleanup_ResolverClosed(t *testing.T) {
	solver := newMockSolver("dns-01")
	resolver := NewChallengeResolver()
	solver.solveFunc = func(context.Context, string, *acme.Challenge, string) error {
		return resolver.Close()
	}
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	if err := resolver.SolveWithCleanup(context.Background(), cleanupTestAuthz(), "keyAuth", nil); err != nil {
		t.Errorf("SolveWithCleanup: %v", err)
	}
	if !solver.wasCleanupCalled() {
		t.Error("the challenge was not cleaned up")
	}
}

// TestDNSSolver_FailedCleanupCanBeRetried: a record the provider failed to
// remove stays known, so the next Cleanup asks for the same record again.
func TestDNSSolver_FailedCleanupCanBeRetried(t *testing.T) {
	provider := newMockDNSProvider()
	cleanups := 0
	provider.cleanupFunc = func(context.Context, string, string, string) error {
		if cleanups++; cleanups == 1 {
			return errors.New("provider unavailable")
		}
		return nil
	}
	solver, err := NewDNSSolver(provider)
	if err != nil {
		t.Fatal(err)
	}
	challenge := &acme.Challenge{Type: "dns-01", Token: "token"}
	if err := solver.Solve(context.Background(), "example.com", challenge, "keyAuth"); err != nil {
		t.Fatalf("Solve: %v", err)
	}

	if err := solver.Cleanup(context.Background(), "example.com", challenge); err == nil {
		t.Fatal("the provider's failure was not reported")
	}
	if n := solver.ActiveRecordCount(); n != 1 {
		t.Errorf("%d records tracked after a failed cleanup, want 1", n)
	}
	if err := solver.Cleanup(context.Background(), "example.com", challenge); err != nil {
		t.Fatalf("second Cleanup: %v", err)
	}
	if n := solver.ActiveRecordCount(); n != 0 {
		t.Errorf("%d records tracked after a cleanup, want 0", n)
	}

	calls := provider.getCleanupCalls()
	if len(calls) != 2 {
		t.Fatalf("the provider was asked %d times, want 2", len(calls))
	}
	for i, call := range calls {
		if call.fqdn != "_acme-challenge.example.com." || call.value != ComputeDNS01ChallengeValue("keyAuth") {
			t.Errorf("cleanup %d asked for %q %q, want the record Solve created", i+1, call.fqdn, call.value)
		}
	}
}

// TestDNSSolver_FailedPresentIsCleanedUp: a provider may have created the
// record it reports a failure for, so the resolver has it removed by value.
func TestDNSSolver_FailedPresentIsCleanedUp(t *testing.T) {
	provider := newMockDNSProvider()
	provider.presentFunc = func(context.Context, string, string, string) error {
		return errors.New("timeout after the record was written")
	}
	solver, err := NewDNSSolver(provider)
	if err != nil {
		t.Fatal(err)
	}
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	if err := resolver.SolveWithCleanup(context.Background(), cleanupTestAuthz(), "keyAuth", nil); err == nil {
		t.Fatal("the provider's failure was not reported")
	}
	calls := provider.getCleanupCalls()
	if len(calls) != 1 || calls[0].value != ComputeDNS01ChallengeValue("keyAuth") {
		t.Errorf("cleanup calls = %+v, want one for the record's value", calls)
	}
}

// TestPreCheckDNSSolver_CleanupAfterDeadline: when the caller's deadline ends
// the pre-check, the record is still removed, and removed only once when a
// resolver runs the solver.
func TestPreCheckDNSSolver_CleanupAfterDeadline(t *testing.T) {
	provider := newMockDNSProvider()
	provider.cleanupFunc = func(ctx context.Context, _, _, _ string) error {
		return checkCleanupContext(ctx)
	}
	base, err := NewDNSSolver(provider)
	if err != nil {
		t.Fatal(err)
	}
	solver := WrapPreCheck(base, &PreCheckOption{
		Timeout:   time.Minute,
		Interval:  5 * time.Millisecond,
		CheckFunc: func(context.Context, string, string) error { return ErrDNSRecordNotPresent },
	})
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err = resolver.Solve(ctx, cleanupTestAuthz(), "keyAuth")
	if err == nil {
		t.Fatal("the pre-check failure was not reported")
	}
	if errors.Is(err, ErrDNSRecordCleanup) || errors.Is(err, ErrChallengeCleanupFailed) {
		t.Errorf("the cleanup failed: %v", err)
	}
	if n := solver.ActiveRecordCount(); n != 0 {
		t.Errorf("%d records left, want 0", n)
	}
	if calls := provider.getCleanupCalls(); len(calls) != 1 {
		t.Errorf("the provider was asked to clean up %d times, want once: %+v", len(calls), calls)
	}
}

// TestPreCheckDNSSolver_ReportsLastCheckError: a pre-check that never
// succeeds says what its last check found, not only that time ran out.
func TestPreCheckDNSSolver_ReportsLastCheckError(t *testing.T) {
	base, err := NewDNSSolver(newMockDNSProvider())
	if err != nil {
		t.Fatal(err)
	}
	checks := 0
	solver := WrapPreCheck(base, &PreCheckOption{
		Timeout:  50 * time.Millisecond,
		Interval: 5 * time.Millisecond,
		CheckFunc: func(context.Context, string, string) error {
			checks++
			return fmt.Errorf("check no. %d: SERVFAIL", checks)
		},
	})
	err = solver.Solve(context.Background(), "example.com", &acme.Challenge{Type: "dns-01", Token: "token"}, "keyAuth")
	if err == nil {
		t.Fatal("the pre-check failure was not reported")
	}
	if want := fmt.Sprintf("check no. %d: SERVFAIL", checks); !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want it to name the last check: %s", err, want)
	}
}

// failingSolves are the ways a Solve fails after the provider was asked to
// create the record. Each returns the solver and the caller's context.
var failingSolves = []struct {
	name string
	// canceled tells that the caller's context ended.
	canceled bool
	setUp    func(t *testing.T, provider *mockDNSProvider) (context.Context, *DNSSolver)
}{
	{
		name: "present fails after writing",
		setUp: func(t *testing.T, provider *mockDNSProvider) (context.Context, *DNSSolver) {
			provider.presentFunc = func(context.Context, string, string, string) error {
				return errors.New("timeout after the record was written")
			}
			return context.Background(), newTestDNSSolver(t, provider)
		},
	},
	{
		name:     "caller ends in the propagation wait",
		canceled: true,
		setUp: func(t *testing.T, provider *mockDNSProvider) (context.Context, *DNSSolver) {
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			provider.presentFunc = func(context.Context, string, string, string) error { cancel(); return nil }
			return ctx, newTestDNSSolver(t, provider, WithPropagationWait(time.Hour))
		},
	},
	{
		name: "propagation check times out",
		setUp: func(t *testing.T, provider *mockDNSProvider) (context.Context, *DNSSolver) {
			return context.Background(), newTestDNSSolver(t, provider,
				WithPropagationCheck(20*time.Millisecond, 5*time.Millisecond),
				WithNameservers([]string{unusableNameserver}))
		},
	},
	{
		name:     "caller ends in the propagation check",
		canceled: true,
		setUp: func(t *testing.T, provider *mockDNSProvider) (context.Context, *DNSSolver) {
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			provider.presentFunc = func(context.Context, string, string, string) error { cancel(); return nil }
			return ctx, newTestDNSSolver(t, provider,
				WithPropagationCheck(time.Hour, time.Hour),
				WithNameservers([]string{unusableNameserver}))
		},
	},
}

// unusableNameserver has no valid port, so a query to it fails at once and
// without any traffic.
const unusableNameserver = "127.0.0.1:no-port"

func newTestDNSSolver(t *testing.T, provider *mockDNSProvider, opts ...DNSSolverOption) *DNSSolver {
	t.Helper()
	solver, err := NewDNSSolver(provider, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return solver
}

// trackingSolver is what DNSSolver and PreCheckDNSSolver share here.
type trackingSolver interface {
	ChallengeSolver
	ActiveRecordCount() int
}

// dnsSolverForms are the two ways to use a DNSSolver.
var dnsSolverForms = []struct {
	name string
	wrap func(*DNSSolver) trackingSolver
}{
	{"DNSSolver", func(s *DNSSolver) trackingSolver { return s }},
	{"PreCheckDNSSolver", func(s *DNSSolver) trackingSolver {
		return WrapPreCheck(s, &PreCheckOption{CheckFunc: func(context.Context, string, string) error { return nil }})
	}},
}

// TestDNSSolver_FailedSolveRollsBack: a Solve that fails after the provider
// was asked for the record has it deleted again, once, without a resolver.
func TestDNSSolver_FailedSolveRollsBack(t *testing.T) {
	challenge := &acme.Challenge{Type: "dns-01", Token: "test-token"}
	want := []cleanupCall{{
		domain: "example.com", fqdn: "_acme-challenge.example.com.", value: ComputeDNS01ChallengeValue("keyAuth"),
	}}
	for _, form := range dnsSolverForms {
		for _, tc := range failingSolves {
			t.Run(form.name+"/"+tc.name, func(t *testing.T) {
				provider := newMockDNSProvider()
				provider.cleanupFunc = func(ctx context.Context, _, _, _ string) error { return checkCleanupContext(ctx) }
				ctx, base := tc.setUp(t, provider)
				solver := form.wrap(base)

				err := solver.Solve(ctx, "example.com", challenge, "keyAuth")
				if err == nil || errors.Is(err, ErrDNSRecordCleanup) {
					t.Fatalf("err = %v, want only the failure to solve", err)
				}
				if got := errors.Is(err, context.Canceled); got != tc.canceled {
					t.Errorf("err = %v, matches context.Canceled: %v, want %v", err, got, tc.canceled)
				}
				if calls := provider.getCleanupCalls(); !slices.Equal(calls, want) {
					t.Errorf("cleanup calls = %+v, want %+v", calls, want)
				}
				if n := solver.ActiveRecordCount(); n != 0 {
					t.Errorf("%d records tracked, want 0", n)
				}
			})

			t.Run(form.name+"/"+tc.name+"/by a resolver", func(t *testing.T) {
				provider := newMockDNSProvider()
				ctx, base := tc.setUp(t, provider)
				resolver := NewChallengeResolver()
				if err := resolver.RegisterSolver(form.wrap(base)); err != nil {
					t.Fatal(err)
				}
				if _, err := resolver.Solve(ctx, cleanupTestAuthz(), "keyAuth"); err == nil {
					t.Fatal("the failure was not reported")
				}
				if calls := provider.getCleanupCalls(); !slices.Equal(calls, want) {
					t.Errorf("cleanup calls = %+v, want %+v", calls, want)
				}
				if n := len(resolver.outstanding); n != 0 {
					t.Errorf("%d challenges outstanding, want 0", n)
				}
			})

			t.Run(form.name+"/"+tc.name+"/deletion fails", func(t *testing.T) {
				provider := newMockDNSProvider()
				provider.cleanupFunc = func(context.Context, string, string, string) error {
					return errors.New("provider unavailable")
				}
				ctx, base := tc.setUp(t, provider)
				solver := form.wrap(base)

				err := solver.Solve(ctx, "example.com", challenge, "keyAuth")
				var cleanupErr *DNSCleanupError
				if !errors.As(err, &cleanupErr) || cleanupErr.Domain != "example.com" {
					t.Fatalf("err = %v, want a *DNSCleanupError for example.com", err)
				}
				if got := errors.Is(err, context.Canceled); got != tc.canceled {
					t.Errorf("err = %v, matches context.Canceled: %v, want %v", err, got, tc.canceled)
				}
				if n := solver.ActiveRecordCount(); n != 1 {
					t.Errorf("%d records tracked, want 1", n)
				}

				provider.cleanupFunc = nil
				if err := solver.Cleanup(context.Background(), "example.com", challenge); err != nil {
					t.Fatalf("Cleanup: %v", err)
				}
				if calls := provider.getCleanupCalls(); len(calls) != 2 || calls[1] != want[0] {
					t.Errorf("cleanup calls = %+v, want a second one for %+v", calls, want[0])
				}
				if n := solver.ActiveRecordCount(); n != 0 {
					t.Errorf("%d records tracked, want 0", n)
				}
			})
		}
	}
}

// waitContext reports on waiting that somebody asked for its Done channel,
// which is how a caller waits for a record lock.
type waitContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func newWaitContext(ctx context.Context) *waitContext {
	return &waitContext{Context: ctx, waiting: make(chan struct{})}
}

func (c *waitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

// orderTestTimeout ends a test of the order that hangs.
const orderTestTimeout = 10 * time.Second

// receive returns the next value of ch, and fails the test if none comes.
func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(orderTestTimeout):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// goCall runs f and delivers its result.
func goCall(f func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	return done
}

// TestDNSSolver_SameRecordIsSerialized: while the provider works on a record,
// a second call for that record waits, or ends with its context, and a call
// for another DNS name does not wait.
func TestDNSSolver_SameRecordIsSerialized(t *testing.T) {
	const domain = "example.com"
	challenge := &acme.Challenge{Type: "dns-01", Token: "token"}
	solve := func(ctx context.Context, s *DNSSolver, c *acme.Challenge) error {
		return s.Solve(ctx, domain, c, c.Token+".key")
	}
	cleanup := func(ctx context.Context, s *DNSSolver, c *acme.Challenge) error {
		return s.Cleanup(ctx, domain, c)
	}

	for _, tc := range []struct {
		name string
		// first blocks in the provider, second has to wait for it.
		first, second func(context.Context, *DNSSolver, *acme.Challenge) error
		blockCleanUp  bool
		// tracked is the number of records left once both returned.
		tracked int
	}{
		{name: "Solve waits for Cleanup", first: cleanup, second: solve, blockCleanUp: true, tracked: 1},
		{name: "Cleanup waits for Solve", first: solve, second: cleanup, tracked: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := newMockDNSProvider()
			solver := newTestDNSSolver(t, provider)
			if tc.blockCleanUp {
				if err := solve(context.Background(), solver, challenge); err != nil {
					t.Fatal(err)
				}
			}
			entered, release := make(chan struct{}), make(chan struct{})
			releaseOnce := sync.OnceFunc(func() { close(release) })
			t.Cleanup(releaseOnce)
			block := func(_ context.Context, _, _, value string) error {
				if value == ComputeDNS01ChallengeValue("token.key") {
					entered <- struct{}{}
					<-release
				}
				return nil
			}
			if tc.blockCleanUp {
				provider.cleanupFunc = block
			} else {
				provider.presentFunc = block
			}
			calls := func() int { return len(provider.getPresentCalls()) + len(provider.getCleanupCalls()) }

			first := goCall(func() error { return tc.first(context.Background(), solver, challenge) })
			receive(t, entered, "the first call to reach the provider")
			before := calls()

			// A caller that waits ends with its context.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			waiter := newWaitContext(ctx)
			gaveUp := goCall(func() error { return tc.second(waiter, solver, challenge) })
			receive(t, waiter.waiting, "the second call to wait")
			cancel()
			if err := receive(t, gaveUp, "the canceled call to end"); !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v, want context.Canceled", err)
			}

			waiter = newWaitContext(context.Background())
			second := goCall(func() error { return tc.second(waiter, solver, challenge) })
			receive(t, waiter.waiting, "the second call to wait")
			if n := calls(); n != before {
				t.Errorf("%d provider calls for the record while one was running", n-before)
			}

			// Another name is not affected.
			free := goCall(func() error {
				ctx, other := context.Background(), &acme.Challenge{Type: "dns-01", Token: "other"}
				return errors.Join(
					solver.Solve(ctx, "other.example.com", other, "other.key"),
					solver.Cleanup(ctx, "other.example.com", other),
				)
			})
			if err := receive(t, free, "the calls for another name"); err != nil {
				t.Errorf("another name: %v", err)
			}

			releaseOnce()
			if err := receive(t, first, "the first call"); err != nil {
				t.Errorf("first call: %v", err)
			}
			if err := receive(t, second, "the second call"); err != nil {
				t.Errorf("second call: %v", err)
			}
			if n := solver.ActiveRecordCount(); n != tc.tracked {
				t.Errorf("%d records tracked, want %d", n, tc.tracked)
			}
			if n := len(solver.recordLocks); n != 0 {
				t.Errorf("%d locks left, want 0", n)
			}
		})
	}
}

// TestDNSSolver_RollBackLeavesALaterRecord: a Solve that fails after its
// record was cleaned up and presented again by another Solve does not delete
// the record of that other Solve.
func TestDNSSolver_RollBackLeavesALaterRecord(t *testing.T) {
	for _, tc := range []struct {
		name  string
		solve func(context.Context, *testing.T, ChallengeSolver) error
		// deletions is 0 when the first record is a resolver's: Cleanup leaves
		// it, and the rollback leaves it to the later Solve, which shares it.
		deletions int
	}{
		{"by the solver", func(ctx context.Context, _ *testing.T, solver ChallengeSolver) error {
			return solver.Solve(ctx, "example.com", cleanupTestAuthz().Challenges[0], "keyAuth")
		}, 1},
		{"by a resolver", func(ctx context.Context, t *testing.T, solver ChallengeSolver) error {
			resolver := NewChallengeResolver()
			if err := resolver.RegisterSolver(solver); err != nil {
				t.Fatal(err)
			}
			_, err := resolver.Solve(ctx, cleanupTestAuthz(), "keyAuth")
			if n := len(resolver.outstanding); n != 0 {
				t.Errorf("%d challenges outstanding, want 0", n)
			}
			return err
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := newMockDNSProvider()
			base := newTestDNSSolver(t, provider)
			challenge := cleanupTestAuthz().Challenges[0]
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			solver := WrapPreCheck(base, &PreCheckOption{
				CheckFunc: func(context.Context, string, string) error {
					defer cancel()
					if err := base.Cleanup(context.Background(), "example.com", challenge); err != nil {
						t.Errorf("Cleanup: %v", err)
					}
					if err := base.Solve(context.Background(), "example.com", challenge, "keyAuth"); err != nil {
						t.Errorf("Solve: %v", err)
					}
					return ErrDNSRecordNotPresent
				},
			})
			if err := tc.solve(ctx, t, solver); !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v, want context.Canceled", err)
			}
			if n := len(provider.getCleanupCalls()); n != tc.deletions {
				t.Errorf("%d deletions, want %d", n, tc.deletions)
			}
			if n := base.ActiveRecordCount(); n != 1 {
				t.Errorf("%d records tracked, want the later one", n)
			}
		})
	}
}

// TestDNSSolver_CleanupLeavesALaterSetup: when a challenge is solved again by
// the same DNS solver while its first use is running, the end of the first use
// leaves the later record alone, and Cleanup deletes that record once.
func TestDNSSolver_CleanupLeavesALaterSetup(t *testing.T) {
	provider := newMockDNSProvider()
	solver := newTestDNSSolver(t, provider)
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	authz := cleanupTestAuthz()
	err := resolver.SolveWithCleanup(ctx, authz, "keyAuth", func(ctx context.Context, _ *acme.Challenge) error {
		_, err := resolver.Solve(ctx, authz, "keyAuth")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(provider.getCleanupCalls()); n != 0 {
		t.Errorf("%d deletions while the later record is in use, want 0", n)
	}
	if err := resolver.Cleanup(ctx, "example.com", authz.Challenges[0]); err != nil {
		t.Fatal(err)
	}
	if n := len(provider.getCleanupCalls()); n != 1 {
		t.Errorf("%d deletions, want 1", n)
	}
	if n := solver.ActiveRecordCount() + len(resolver.outstanding); n != 0 {
		t.Errorf("%d records and challenges left, want 0", n)
	}
}

// zoneProvider is a DNS provider that keeps each value once, as a zone does:
// presenting a value that is there already succeeds and adds nothing.
type zoneProvider struct {
	*mockDNSProvider
	mu   sync.Mutex
	live map[string]bool
	// failCleanUps is the number of deletions that still fail.
	failCleanUps int
}

func newZoneProvider() *zoneProvider {
	p := &zoneProvider{mockDNSProvider: newMockDNSProvider(), live: make(map[string]bool)}
	p.presentFunc = func(_ context.Context, _, _, value string) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.live[value] = true
		return nil
	}
	p.cleanupFunc = func(_ context.Context, _, _, value string) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.failCleanUps > 0 {
			p.failCleanUps--
			return errors.New("provider unavailable")
		}
		delete(p.live, value)
		return nil
	}
	return p
}

// check fails the test unless the zone has exactly the values of keyAuths.
func (p *zoneProvider) check(t *testing.T, when string, keyAuths ...string) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.live) != len(keyAuths) {
		t.Errorf("%s: %d records in the zone, want %d", when, len(p.live), len(keyAuths))
	}
	for _, keyAuth := range keyAuths {
		if !p.live[ComputeDNS01ChallengeValue(keyAuth)] {
			t.Errorf("%s: the record of %q is gone", when, keyAuth)
		}
	}
}

// solveSetups has a new resolver solve the challenge once for each keyAuth.
// The last character of a keyAuth is not part of it but of the token, so that
// one record can be shared across tokens.
func solveSetups(t *testing.T, solver ChallengeSolver, keyAuths ...string) (*ChallengeResolver, []*solvedChallenge) {
	t.Helper()
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	var setups []*solvedChallenge
	for _, keyAuth := range keyAuths {
		authz := cleanupTestAuthz()
		authz.Challenges[0].Token += keyAuth[len(keyAuth)-1:]
		_, solved, err := resolver.solve(context.Background(), authz, keyAuth[:len(keyAuth)-1])
		if err != nil {
			t.Fatal(err)
		}
		setups = append(setups, solved)
	}
	return resolver, setups
}

// TestDNSSolver_SharedRecord: two setups with one key authorization share a
// record. It stays until the last of them ends, whichever that is.
func TestDNSSolver_SharedRecord(t *testing.T) {
	ctx := context.Background()
	for _, tokens := range []struct {
		name     string
		keyAuths []string
	}{
		{"one token", []string{"keyAuth1", "keyAuth1"}},
		{"two tokens", []string{"keyAuth1", "keyAuth2"}},
	} {
		for _, order := range []struct {
			name        string
			first, last int
		}{
			{"newer ends first", 1, 0},
			{"older ends first", 0, 1},
		} {
			t.Run(tokens.name+"/"+order.name, func(t *testing.T) {
				provider := newZoneProvider()
				solver, err := NewDNSSolver(provider)
				if err != nil {
					t.Fatal(err)
				}
				resolver, setups := solveSetups(t, solver, tokens.keyAuths...)

				if err := resolver.cleanUpSolved(ctx, setups[order.first]); err != nil {
					t.Fatal(err)
				}
				provider.check(t, "after the first cleanup", "keyAuth")

				provider.failCleanUps = 1
				if err := resolver.cleanUpSolved(ctx, setups[order.last]); err == nil {
					t.Error("the failed deletion was not reported")
				}
				if n := solver.ActiveRecordCount(); n != 1 {
					t.Errorf("%d records tracked after a failed deletion, want 1", n)
				}
				if err := resolver.cleanUpSolved(ctx, setups[order.last]); err != nil {
					t.Error(err)
				}
				provider.check(t, "after the last cleanup")
				if n := solver.ActiveRecordCount() + len(resolver.outstanding); n != 0 {
					t.Errorf("%d records and challenges left, want 0", n)
				}
			})
		}
	}
}

// TestDNSSolver_FailedSolveLeavesASharedRecord: the rollback of a failed Solve
// does not delete a record that an earlier setup still needs.
func TestDNSSolver_FailedSolveLeavesASharedRecord(t *testing.T) {
	ctx := context.Background()
	provider := newZoneProvider()
	solver, err := NewDNSSolver(provider)
	if err != nil {
		t.Fatal(err)
	}
	resolver, setups := solveSetups(t, solver, "keyAuth1")
	provider.presentFunc = func(context.Context, string, string, string) error { return errors.New("present failed") }
	if err := solver.Solve(ctx, "example.com", setups[0].challenge, "keyAuth"); err == nil {
		t.Fatal("the provider's failure was not reported")
	}
	provider.check(t, "after the failed Solve", "keyAuth")
	if err := resolver.cleanUpSolved(ctx, setups[0]); err != nil {
		t.Fatal(err)
	}
	provider.check(t, "after the cleanup")
}

// TestDNSSolver_LaterOwnerDeletesAfterAFailure: a setup whose deletion failed
// does not need the record any more, so the end of a later setup deletes it.
func TestDNSSolver_LaterOwnerDeletesAfterAFailure(t *testing.T) {
	ctx := context.Background()
	provider := newZoneProvider()
	solver, err := NewDNSSolver(provider)
	if err != nil {
		t.Fatal(err)
	}
	resolver, first := solveSetups(t, solver, "keyAuth1")
	provider.failCleanUps = 1
	if err := resolver.cleanUpSolved(ctx, first[0]); err == nil {
		t.Fatal("the failed deletion was not reported")
	}
	laterResolver, later := solveSetups(t, solver, "keyAuth1")
	if err := laterResolver.cleanUpSolved(ctx, later[0]); err != nil {
		t.Fatal(err)
	}
	provider.check(t, "after the later cleanup")
	calls := len(provider.getCleanupCalls())
	if err := resolver.cleanUpSolved(ctx, first[0]); err != nil {
		t.Errorf("retry of the first cleanup: %v", err)
	}
	if n := len(provider.getCleanupCalls()); n != calls {
		t.Errorf("the retry asked the provider %d times for a record that is gone", n-calls)
	}
}

// TestDNSSolver_CleanupReachesEveryValue: a challenge solved with two key
// authorizations has two records, and both are deleted, also when a deletion
// failed once.
func TestDNSSolver_CleanupReachesEveryValue(t *testing.T) {
	ctx := context.Background()
	challenge := cleanupTestAuthz().Challenges[0]
	type parts struct {
		solve   func(keyAuth string) error
		cleanup func() error
	}
	for _, tc := range []struct {
		name string
		use  func(*testing.T, *DNSSolver) parts
	}{
		{"by the solver", func(_ *testing.T, solver *DNSSolver) parts {
			return parts{
				func(keyAuth string) error { return solver.Solve(ctx, "example.com", challenge, keyAuth) },
				func() error { return solver.Cleanup(ctx, "example.com", challenge) },
			}
		}},
		{"by a resolver", func(t *testing.T, solver *DNSSolver) parts {
			resolver := NewChallengeResolver()
			if err := resolver.RegisterSolver(solver); err != nil {
				t.Fatal(err)
			}
			return parts{
				func(keyAuth string) error { _, err := resolver.Solve(ctx, cleanupTestAuthz(), keyAuth); return err },
				func() error { return resolver.Cleanup(ctx, "example.com", challenge) },
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := newZoneProvider()
			solver, err := NewDNSSolver(provider)
			if err != nil {
				t.Fatal(err)
			}
			use := tc.use(t, solver)
			if err := errors.Join(use.solve("first"), use.solve("second")); err != nil {
				t.Fatal(err)
			}
			provider.check(t, "after both solves", "first", "second")

			provider.failCleanUps = 1
			if err := use.cleanup(); err == nil {
				t.Error("the failed deletion was not reported")
			}
			if n := solver.ActiveRecordCount(); n != 1 {
				t.Errorf("%d records tracked after a failed deletion, want 1", n)
			}
			if err := use.cleanup(); err != nil {
				t.Error(err)
			}
			provider.check(t, "after the second cleanup")
			if n := solver.ActiveRecordCount(); n != 0 {
				t.Errorf("%d records tracked, want 0", n)
			}
		})
	}
}

// TestDNSSolver_CleanupWithoutASetup: a Cleanup without a resolver releases
// what no resolver's setup owns, and nothing else.
func TestDNSSolver_CleanupWithoutASetup(t *testing.T) {
	ctx := context.Background()
	provider := newZoneProvider()
	solver, err := NewDNSSolver(provider)
	if err != nil {
		t.Fatal(err)
	}
	resolver, setups := solveSetups(t, solver, "resolver1")
	challenge := setups[0].challenge
	if err := solver.Solve(ctx, "example.com", challenge, "direct"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := solver.Cleanup(ctx, "example.com", challenge); err != nil {
			t.Fatal(err)
		}
		provider.check(t, "after a Cleanup without a resolver", "resolver")
	}
	if n := len(provider.getCleanupCalls()); n != 1 {
		t.Errorf("%d deletions, want 1", n)
	}
	if err := resolver.Cleanup(ctx, "example.com", challenge); err != nil {
		t.Fatal(err)
	}
	provider.check(t, "after the resolver's Cleanup")
}

// detachingSolver calls a DNSSolver without the context it was given.
type detachingSolver struct {
	*DNSSolver
	// alsoCleanup has Cleanup drop the context too.
	alsoCleanup bool
	// copies has Solve drop the challenge too, and pass on a copy.
	copies bool
	// copiesCleanup has Cleanup drop both, and pass on a copy.
	copiesCleanup bool
	// afterErr is what Solve returns once the DNSSolver has succeeded.
	afterErr error
}

func (s detachingSolver) Solve(_ context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
	if s.copies {
		challenge = cloneChallenge(challenge)
	}
	if err := s.DNSSolver.Solve(context.Background(), domain, challenge, keyAuth); err != nil {
		return err
	}
	return s.afterErr
}

func (s detachingSolver) Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error {
	if s.alsoCleanup || s.copiesCleanup {
		ctx = context.Background()
	}
	if s.copiesCleanup {
		challenge = cloneChallenge(challenge)
	}
	return s.DNSSolver.Cleanup(ctx, domain, challenge)
}

// TestDNSSolver_WrappedOwnerEndsAlone: the end of a setup whose wrapping solver
// dropped the context releases its own claim to a record, and not that of a
// direct Solve for the same record. The other way round is the same.
func TestDNSSolver_WrappedOwnerEndsAlone(t *testing.T) {
	ctx := context.Background()
	solveErr, presentErr := errors.New("solve failed"), errors.New("present failed")
	for _, tc := range []struct {
		name    string
		wrapper detachingSolver
		// directEndsFirst has the direct owner end while the setup is live.
		directEndsFirst bool
		// failPresent has the provider fail for the wrapped Solve.
		failPresent bool
		wantErr     error
	}{
		{name: "wrapped ends first"},
		{name: "wrapped ends first, Cleanup detached", wrapper: detachingSolver{alsoCleanup: true}},
		{name: "direct ends first", directEndsFirst: true},
		{name: "wrapper fails after the record was made", wrapper: detachingSolver{afterErr: solveErr}, wantErr: solveErr},
		{name: "provider fails", failPresent: true, wantErr: caerrors.DNSError("dns-01: failed to present record: %v", presentErr)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := newZoneProvider()
			solver := newTestDNSSolver(t, provider.mockDNSProvider)
			tc.wrapper.DNSSolver = solver
			resolver := NewChallengeResolver()
			if err := resolver.RegisterSolver(tc.wrapper); err != nil {
				t.Fatal(err)
			}
			// Both use the same challenge, so only the owners differ.
			authz := cleanupTestAuthz()
			direct := authz.Challenges[0]
			if err := solver.Solve(ctx, "example.com", direct, "keyAuth"); err != nil {
				t.Fatal(err)
			}
			if tc.failPresent {
				provider.presentFunc = func(context.Context, string, string, string) error { return presentErr }
			}

			err := resolver.SolveWithCleanup(ctx, authz, "keyAuth", func(context.Context, *acme.Challenge) error {
				if n := solver.ActiveRecordCount(); n != 2 {
					t.Errorf("%d owners, want 2", n)
				}
				if tc.directEndsFirst {
					if err := solver.Cleanup(ctx, "example.com", direct); err != nil {
						t.Error(err)
					}
				}
				provider.check(t, "while the wrapped setup is live", "keyAuth")
				return nil
			})
			if tc.wantErr == nil && err != nil || tc.wantErr != nil && (err == nil || err.Error() != tc.wantErr.Error()) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
			if !tc.directEndsFirst {
				provider.check(t, "after the wrapped setup ended", "keyAuth")
				if n := solver.ActiveRecordCount(); n != 1 {
					t.Errorf("%d owners, want the direct one", n)
				}
				if err := solver.Cleanup(ctx, "example.com", direct); err != nil {
					t.Error(err)
				}
			}
			provider.check(t, "after both ended")
			if n := solver.ActiveRecordCount() + len(resolver.outstanding); n != 0 {
				t.Errorf("%d records and challenges left, want 0", n)
			}
		})
	}
}

// TestDNSSolver_UnknownOwner: when a wrapping solver passed on neither the
// context nor the challenge, the resolver's Cleanup fails and deletes nothing.
// Cleanup of the DNSSolver releases the record.
func TestDNSSolver_UnknownOwner(t *testing.T) {
	ctx := context.Background()
	provider := newZoneProvider()
	solver := newTestDNSSolver(t, provider.mockDNSProvider)
	resolver, setups := solveSetups(t, detachingSolver{DNSSolver: solver, copies: true}, "keyAuth1")
	challenge := setups[0].challenge
	if err := resolver.Cleanup(ctx, "example.com", challenge); !errors.Is(err, errUnknownOwner) {
		t.Errorf("err = %v, want %v", err, errUnknownOwner)
	}
	provider.check(t, "after the refused cleanup", "keyAuth")
	if err := solver.Cleanup(ctx, "example.com", challenge); err != nil {
		t.Error(err)
	}
	provider.check(t, "after the solver's Cleanup")
	if err := resolver.Cleanup(ctx, "example.com", challenge); err != nil {
		t.Errorf("Cleanup once the record is gone: %v", err)
	}
	if n := len(resolver.outstanding); n != 0 {
		t.Errorf("%d challenges outstanding, want 0", n)
	}
}

// TestDNSSolver_UnnamedCleanupLeavesADirectOwner: when a wrapping solver drops
// both the context and the challenge for Cleanup, the cleanup fails and leaves
// the record of a direct owner, and its own. The direct owner can still end.
func TestDNSSolver_UnnamedCleanupLeavesADirectOwner(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wrapper detachingSolver
		// left is what is live after the direct owner has ended too.
		left []string
	}{
		{name: "both calls", wrapper: detachingSolver{copies: true, copiesCleanup: true}},
		{name: "Cleanup only", wrapper: detachingSolver{copiesCleanup: true}, left: []string{"wrapped"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			provider := newZoneProvider()
			solver := newTestDNSSolver(t, provider.mockDNSProvider)
			tc.wrapper.DNSSolver = solver
			resolver, setups := solveSetups(t, tc.wrapper, "wrapped1")
			challenge := setups[0].challenge
			if err := solver.Solve(ctx, "example.com", challenge, "direct"); err != nil {
				t.Fatal(err)
			}

			if err := resolver.Cleanup(ctx, "example.com", challenge); !errors.Is(err, errUnknownOwner) {
				t.Errorf("err = %v, want %v", err, errUnknownOwner)
			}
			provider.check(t, "after the refused cleanup", "direct", "wrapped")
			if n := len(resolver.outstanding); n != 1 {
				t.Errorf("%d challenges outstanding, want 1", n)
			}

			if err := solver.Cleanup(ctx, "example.com", challenge); err != nil {
				t.Errorf("Cleanup of the direct owner: %v", err)
			}
			provider.check(t, "after the direct owner ended", tc.left...)
		})
	}
}

// TestDNSSolver_DirectCleanupDuringAResolverCall: a resolver's call for the same
// domain and token does not stop a direct Cleanup when the resolver uses the
// DNSSolver itself.
func TestDNSSolver_DirectCleanupDuringAResolverCall(t *testing.T) {
	ctx := context.Background()
	for _, form := range dnsSolverForms {
		t.Run(form.name, func(t *testing.T) {
			provider := newZoneProvider()
			solver := newTestDNSSolver(t, provider.mockDNSProvider)
			resolver, setups := solveSetups(t, form.wrap(solver), "resolver1")
			challenge := setups[0].challenge
			if err := solver.Solve(ctx, "example.com", challenge, "direct"); err != nil {
				t.Fatal(err)
			}
			_, err := callSolver(ctx, setups[0], challenge, func(context.Context, *acme.Challenge) error {
				return solver.Cleanup(ctx, "example.com", challenge)
			})
			if err != nil {
				t.Errorf("direct Cleanup: %v", err)
			}
			provider.check(t, "after the direct Cleanup", "resolver")
			if err := resolver.Cleanup(ctx, "example.com", challenge); err != nil {
				t.Error(err)
			}
			provider.check(t, "after both ended")
		})
	}
}

// TestDNSSolver_DetachedCleanupEndsWithTheResolver: a Cleanup that got only the
// challenge from its wrapping solver ends when the resolver's call does, while
// it waits for the DNS name and while the provider deletes the record.
func TestDNSSolver_DetachedCleanupEndsWithTheResolver(t *testing.T) {
	const limit = 5 * time.Second
	for _, tc := range []struct {
		name string
		// inDeletion has the provider hold the deletion up, instead of another
		// caller the lock of the name.
		inDeletion bool
		// cancel ends the resolver's call by canceling it at limit.
		cancel  bool
		wantErr error
	}{
		{name: "deadline while waiting for the name", wantErr: context.DeadlineExceeded},
		{name: "canceled while waiting for the name", cancel: true, wantErr: context.Canceled},
		{name: "deadline during the deletion", inDeletion: true, wantErr: context.DeadlineExceeded},
		{name: "canceled during the deletion", inDeletion: true, cancel: true, wantErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				provider := newZoneProvider()
				solver := newTestDNSSolver(t, provider.mockDNSProvider)
				resolver, setups := solveSetups(t, detachingSolver{DNSSolver: solver, alsoCleanup: true}, "keyAuth1")
				challenge := setups[0].challenge

				release := make(chan struct{})
				releaseOnce := sync.OnceFunc(func() { close(release) })
				defer releaseOnce()
				deleteRecord := provider.cleanupFunc
				var ended error
				if tc.inDeletion {
					provider.cleanupFunc = func(ctx context.Context, _, _, _ string) error {
						select {
						case <-ctx.Done():
							ended = ctx.Err()
							return ended
						case <-release:
							return errors.New("the deletion was not ended")
						}
					}
				} else {
					unlock, err := solver.lockName(t.Context(), buildACMEChallengeFQDN("example.com"))
					if err != nil {
						t.Fatal(err)
					}
					releaseOnce = sync.OnceFunc(unlock)
				}

				var ctx context.Context
				var cancel context.CancelFunc
				if tc.cancel {
					ctx, cancel = context.WithCancel(context.Background())
					time.AfterFunc(limit, cancel)
				} else {
					ctx, cancel = context.WithTimeout(context.Background(), limit)
				}
				defer cancel()
				start := time.Now()
				done := goCall(func() error { return resolver.Cleanup(ctx, "example.com", challenge) })
				select {
				case err := <-done:
					if !tc.inDeletion {
						ended = err
					}
					if err == nil || !errors.Is(ended, tc.wantErr) {
						t.Errorf("err = %v, ended by %v, want %v", err, ended, tc.wantErr)
					}
					if took := time.Since(start); took != limit {
						t.Errorf("the cleanup ended after %v, want %v", took, limit)
					}
				case <-time.After(time.Minute):
					t.Error("the cleanup outlives the resolver's call")
					releaseOnce()
					<-done
					return
				}
				provider.check(t, "after the cleanup that ended", "keyAuth")

				// The setup is still there for another try.
				releaseOnce()
				provider.cleanupFunc = deleteRecord
				if err := resolver.Cleanup(context.Background(), "example.com", challenge); err != nil {
					t.Error(err)
				}
				provider.check(t, "after the second cleanup")
			})
		})
	}
}

// recordSetProvider keeps the values of one name in a record set that it reads
// and replaces as a whole, as Azure DNS and Cloud DNS do. A write fails when
// the set has changed since it was read.
type recordSetProvider struct {
	mu      sync.Mutex
	values  []string
	version int
	// read is called between reading and writing the set.
	read func()
}

func (p *recordSetProvider) update(change func([]string) []string) error {
	p.mu.Lock()
	values, version := slices.Clone(p.values), p.version
	p.mu.Unlock()
	p.read()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.version != version {
		return errors.New("the record set has changed since it was read")
	}
	p.values, p.version = change(values), version+1
	return nil
}

func (p *recordSetProvider) Present(_ context.Context, _, _, value string) error {
	return p.update(func(values []string) []string { return append(values, value) })
}

func (p *recordSetProvider) CleanUp(_ context.Context, _, _, value string) error {
	return p.update(func(values []string) []string {
		return slices.DeleteFunc(values, func(v string) bool { return v == value })
	})
}

// TestDNSSolver_RecordSetUpdatesTakeTurns: calls for two values of one DNS
// name do not overlap at the provider, whether they create or delete, and
// however the name is spelled.
func TestDNSSolver_RecordSetUpdatesTakeTurns(t *testing.T) {
	type call struct {
		deletes         bool
		domain, keyAuth string
	}
	challenge := cleanupTestAuthz().Challenges[0]
	solve := func(ctx context.Context, s *DNSSolver, c call) error {
		return s.Solve(ctx, c.domain, &acme.Challenge{Token: challenge.Token + c.keyAuth}, c.keyAuth)
	}
	for _, first := range []call{{false, "example.com", "first"}, {true, "example.com", "first"}} {
		for _, second := range []call{
			{false, "example.com", "second"}, {true, "example.com", "second"},
			{false, "Example.COM.", "second"}, {true, "Example.COM.", "second"},
		} {
			t.Run(fmt.Sprintf("deletes %v then %s deletes %v", first.deletes, second.domain, second.deletes), func(t *testing.T) {
				provider := &recordSetProvider{read: func() {}}
				solver, err := NewDNSSolver(provider)
				if err != nil {
					t.Fatal(err)
				}
				run := func(ctx context.Context, c call) error {
					if c.deletes {
						return solver.Cleanup(ctx, c.domain, &acme.Challenge{Token: challenge.Token + c.keyAuth})
					}
					return solve(ctx, solver, c)
				}
				var want []string
				for _, c := range []call{first, second} {
					if !c.deletes {
						want = append(want, ComputeDNS01ChallengeValue(c.keyAuth))
					} else if err := solve(context.Background(), solver, c); err != nil {
						t.Fatal(err)
					}
				}

				entered, release := make(chan struct{}, 2), make(chan struct{})
				releaseOnce := sync.OnceFunc(func() { close(release) })
				t.Cleanup(releaseOnce)
				provider.read = func() { entered <- struct{}{}; <-release }

				firstDone := goCall(func() error { return run(context.Background(), first) })
				receive(t, entered, "the first call to read the record set")
				waiter := newWaitContext(context.Background())
				secondDone := goCall(func() error { return run(waiter, second) })
				select {
				case <-waiter.waiting:
				case <-entered:
					t.Error("the second call read the record set while the first was changing it")
				case <-time.After(orderTestTimeout):
					t.Fatal("timed out waiting for the second call to wait")
				}
				releaseOnce()
				if err := receive(t, firstDone, "the first call"); err != nil {
					t.Errorf("first call: %v", err)
				}
				if err := receive(t, secondDone, "the second call"); err != nil {
					t.Errorf("second call: %v", err)
				}
				if !slices.Equal(provider.values, want) {
					t.Errorf("record set = %q, want %q", provider.values, want)
				}
			})
		}
	}
}

// TestDNSSolver_SharedValueWaitsForDeletion: while the last owner's deletion of
// a record runs, a Solve under another token that needs the same record waits,
// so that the record is there once it returns.
func TestDNSSolver_SharedValueWaitsForDeletion(t *testing.T) {
	ctx := context.Background()
	provider := newZoneProvider()
	solver := newTestDNSSolver(t, provider.mockDNSProvider)
	resolver, setups := solveSetups(t, solver, "keyAuth1")
	entered, release := make(chan struct{}), make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseOnce)
	remove := provider.cleanupFunc
	provider.cleanupFunc = func(ctx context.Context, domain, fqdn, value string) error {
		entered <- struct{}{}
		<-release
		return remove(ctx, domain, fqdn, value)
	}

	cleanup := goCall(func() error { return resolver.cleanUpSolved(ctx, setups[0]) })
	receive(t, entered, "the deletion to reach the provider")
	presented := len(provider.getPresentCalls())
	later := &acme.Challenge{Type: "dns-01", Token: "test-token2"}
	waiter := newWaitContext(ctx)
	solve := goCall(func() error { return solver.Solve(waiter, "example.com", later, "keyAuth") })
	select {
	case <-waiter.waiting:
	case err := <-solve:
		t.Errorf("Solve returned %v during the deletion", err)
		solve = goCall(func() error { return nil })
	case <-time.After(orderTestTimeout):
		t.Fatal("timed out waiting for Solve to wait")
	}
	if n := len(provider.getPresentCalls()); n != presented {
		t.Errorf("the record was presented during its deletion")
	}
	releaseOnce()
	if err := receive(t, cleanup, "the cleanup"); err != nil {
		t.Errorf("cleanup: %v", err)
	}
	if err := receive(t, solve, "the later Solve"); err != nil {
		t.Errorf("Solve: %v", err)
	}
	provider.check(t, "after the later Solve", "keyAuth")
	if n := solver.ActiveRecordCount(); n != 1 {
		t.Errorf("%d records tracked, want the later one", n)
	}
}

// TestDNSSolver_SpellingsShareARecord: setups for two spellings of one domain
// share its record, and the provider is asked for one name.
func TestDNSSolver_SpellingsShareARecord(t *testing.T) {
	ctx := context.Background()
	spellings := []string{"Example.com", "example.com", "EXAMPLE.COM."}
	provider := newZoneProvider()
	solver := newTestDNSSolver(t, provider.mockDNSProvider)
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	var setups []*solvedChallenge
	for _, domain := range spellings {
		authz := cleanupTestAuthz()
		authz.Identifier.Value = domain
		_, solved, err := resolver.solve(ctx, authz, "keyAuth")
		if err != nil {
			t.Fatal(err)
		}
		setups = append(setups, solved)
	}
	if err := resolver.cleanUpSolved(ctx, setups[0]); err != nil {
		t.Fatal(err)
	}
	provider.check(t, "after the first cleanup", "keyAuth")

	// One spelling reaches the setups of the others.
	if err := resolver.Cleanup(ctx, spellings[1], setups[1].challenge); err != nil {
		t.Fatal(err)
	}
	provider.check(t, "after the last cleanup")
	if n := solver.ActiveRecordCount() + len(resolver.outstanding); n != 0 {
		t.Errorf("%d records and challenges left, want 0", n)
	}
	for i, call := range provider.getPresentCalls() {
		if call.fqdn != "_acme-challenge.example.com." || call.domain != spellings[i] {
			t.Errorf("presented %q for %q, want the canonical name for %q", call.fqdn, call.domain, spellings[i])
		}
	}
	if calls := provider.getCleanupCalls(); len(calls) != 1 || calls[0].fqdn != "_acme-challenge.example.com." {
		t.Errorf("cleanup calls = %+v, want one for the canonical name", calls)
	}

	// The same without a resolver.
	challenge := cleanupTestAuthz().Challenges[0]
	if err := solver.Solve(ctx, spellings[0], challenge, "keyAuth"); err != nil {
		t.Fatal(err)
	}
	if err := solver.Cleanup(ctx, spellings[2], challenge); err != nil {
		t.Fatal(err)
	}
	provider.check(t, "after a direct Cleanup under another spelling")
}

// TestDNSSolver_CleanupWithoutTheSolveContext: a record is deleted also when a
// solver around the DNSSolver did not pass on the context of Solve.
func TestDNSSolver_CleanupWithoutTheSolveContext(t *testing.T) {
	solver := newTestDNSSolver(t, newMockDNSProvider())
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(detachingSolver{DNSSolver: solver}); err != nil {
		t.Fatal(err)
	}
	if err := resolver.SolveWithCleanup(context.Background(), cleanupTestAuthz(), "keyAuth", nil); err != nil {
		t.Fatal(err)
	}
	if n := solver.ActiveRecordCount(); n != 0 {
		t.Errorf("%d records tracked, want 0", n)
	}
}

// TestDNSSolver_RollBackWaitsForCleanup: a rollback that waits while Cleanup
// deletes the record does not delete it a second time.
func TestDNSSolver_RollBackWaitsForCleanup(t *testing.T) {
	provider := newMockDNSProvider()
	entered, release := make(chan struct{}, 2), make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseOnce)
	provider.cleanupFunc = func(context.Context, string, string, string) error {
		entered <- struct{}{}
		<-release
		return nil
	}
	solver := newTestDNSSolver(t, provider)
	ctx := context.Background()
	challenge := &acme.Challenge{Type: "dns-01", Token: "token"}
	record, err := solver.solve(ctx, "example.com", challenge, "keyAuth")
	if err != nil {
		t.Fatal(err)
	}

	cleanup := goCall(func() error { return solver.Cleanup(ctx, "example.com", challenge) })
	receive(t, entered, "Cleanup to reach the provider")
	cause := errors.New("solve failed")
	rollBack := goCall(func() error { return solver.rollBack(ctx, record, cause) })
	waiting := func() bool {
		solver.recordsMu.RLock()
		defer solver.recordsMu.RUnlock()
		return solver.recordLocks[record.fqdn].users == 2
	}
	for deadline := time.Now().Add(orderTestTimeout); !waiting(); runtime.Gosched() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the rollback to wait")
		}
	}

	releaseOnce()
	if err := receive(t, cleanup, "Cleanup"); err != nil {
		t.Errorf("Cleanup: %v", err)
	}
	if err := receive(t, rollBack, "the rollback"); err != cause {
		t.Errorf("rollBack = %v, want only its cause", err)
	}
	if n := len(provider.getCleanupCalls()); n != 1 {
		t.Errorf("%d deletions, want 1", n)
	}
}

// TestPreCheckDNSSolver_CanceledCaller: a caller that cancels after a failed
// check is told so, and not that the DNS timed out.
func TestPreCheckDNSSolver_CanceledCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	solver := WrapPreCheck(newTestDNSSolver(t, newMockDNSProvider()), &PreCheckOption{
		CheckFunc: func(context.Context, string, string) error {
			cancel()
			return errors.New("SERVFAIL")
		},
	})
	err := solver.Solve(ctx, "example.com", &acme.Challenge{Type: "dns-01", Token: "token"}, "keyAuth")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if errors.Is(err, caerrors.ChallengeTimeout) || strings.Contains(err.Error(), "timeout") {
		t.Errorf("err = %v reports a timeout", err)
	}
	if !errors.Is(err, caerrors.DNS) || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Errorf("err = %v, want a DNS error that names the last check", err)
	}
}

// TestPreCheckDNSSolver_CanceledCallerAllowFailure: AllowFailure does not hide
// that the caller has ended: the record is removed and afterSolve does not run.
func TestPreCheckDNSSolver_CanceledCallerAllowFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	provider := newMockDNSProvider()
	solver := WrapPreCheck(newTestDNSSolver(t, provider), &PreCheckOption{
		AllowFailure: true,
		CheckFunc:    func(context.Context, string, string) error { cancel(); return ErrDNSRecordNotPresent },
	})
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	err := resolver.SolveWithCleanup(ctx, cleanupTestAuthz(), "keyAuth", func(context.Context, *acme.Challenge) error {
		t.Error("afterSolve ran for a canceled caller")
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if calls := provider.getCleanupCalls(); len(calls) != 1 || calls[0].value != ComputeDNS01ChallengeValue("keyAuth") {
		t.Errorf("cleanup calls = %+v, want one for the record", calls)
	}
	if n := solver.ActiveRecordCount(); n != 0 {
		t.Errorf("%d records tracked, want 0", n)
	}
}

// retryingSolver solves again when the first attempt fails, and then runs
// after.
// TestPreCheckDNSSolver_CanceledCallerCheckSucceeds: a check that succeeds
// after the caller canceled does not make the Solve succeed.
func TestPreCheckDNSSolver_CanceledCallerCheckSucceeds(t *testing.T) {
	for _, allowFailure := range []bool{false, true} {
		t.Run(fmt.Sprintf("AllowFailure %v", allowFailure), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			provider := newZoneProvider()
			base, err := NewDNSSolver(provider)
			if err != nil {
				t.Fatal(err)
			}
			solver := WrapPreCheck(base, &PreCheckOption{
				AllowFailure: allowFailure,
				CheckFunc:    func(context.Context, string, string) error { cancel(); return nil },
			})
			err = solver.Solve(ctx, "example.com", cleanupTestAuthz().Challenges[0], "keyAuth")
			if !errors.Is(err, context.Canceled) || errors.Is(err, ErrDNSRecordCleanup) {
				t.Errorf("err = %v, want context.Canceled and no cleanup failure", err)
			}
			provider.check(t, "after the canceled Solve")
			if n := solver.ActiveRecordCount(); n != 0 {
				t.Errorf("%d records tracked, want 0", n)
			}
		})
	}
}

// TestWaitForCheck_CanceledCallerCheckSucceeds: the wait that the pre-check and
// the propagation check share does not accept a success after ctx has ended.
func TestWaitForCheck_CanceledCallerCheckSucceeds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := waitForCheck(ctx, time.Minute, time.Minute, func() (bool, error) { cancel(); return true, nil })
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

// TestDNSSolver_CleanupArgumentsOnAClosedSolver: a closed solver reports an
// argument that cannot be used before it reports that it is closed.
func TestDNSSolver_CleanupArgumentsOnAClosedSolver(t *testing.T) {
	challenge := cleanupTestAuthz().Challenges[0]
	for _, tc := range []struct {
		name, domain string
		challenge    *acme.Challenge
		want         error
	}{
		{"empty domain", "", challenge, ErrEmptyDomain},
		{"empty domain and nil challenge", "", nil, ErrEmptyDomain},
		{"nil challenge", "example.com", nil, ErrNilChallenge},
		{"valid arguments", "example.com", challenge, ErrDNSSolverClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			solver := newTestDNSSolver(t, newMockDNSProvider())
			if err := solver.Close(); err != nil {
				t.Fatal(err)
			}
			if err := solver.Cleanup(context.Background(), tc.domain, tc.challenge); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

type retryingSolver struct {
	*DNSSolver
	after func() error
}

func (s retryingSolver) Solve(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
	if s.DNSSolver.Solve(ctx, domain, challenge, keyAuth) == nil {
		return errors.New("the first attempt succeeded")
	}
	time.Sleep(time.Hour)
	if err := s.DNSSolver.Solve(ctx, domain, challenge, keyAuth); err != nil {
		return err
	}
	return s.after()
}

// TestResolver_FailedSolveCleanupDeadline: the rollback inside a failed solve
// and the resolver's cleanup after it share one deadline, and a rollback of an
// earlier attempt does not shorten a later cleanup.
func TestResolver_FailedSolveCleanupDeadline(t *testing.T) {
	t.Run("provider hangs", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			provider := newMockDNSProvider()
			provider.presentFunc = func(context.Context, string, string, string) error { return errors.New("present failed") }
			provider.cleanupFunc = func(ctx context.Context, _, _, _ string) error { <-ctx.Done(); return ctx.Err() }
			solver := newTestDNSSolver(t, provider)
			resolver := NewChallengeResolver()
			if err := resolver.RegisterSolver(solver); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			start := time.Now()
			authz := cleanupTestAuthz()
			if _, err := resolver.Solve(ctx, authz, "keyAuth"); !errors.Is(err, ErrChallengeCleanupFailed) {
				t.Errorf("err = %v, want the cleanup failure", err)
			}
			if took := time.Since(start); took != challengeCleanupTimeout {
				t.Errorf("the failed solve took %v, want %v", took, challengeCleanupTimeout)
			}

			provider.cleanupFunc = nil
			if err := resolver.Cleanup(context.Background(), "example.com", authz.Challenges[0]); err != nil {
				t.Errorf("Cleanup: %v", err)
			}
			if n := solver.ActiveRecordCount() + len(resolver.outstanding); n != 0 {
				t.Errorf("%d records and challenges left, want 0", n)
			}
		})
	})

	for name, afterErr := range map[string]error{"retry succeeds": nil, "retry succeeds, solver fails": errors.New("solver failed")} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				provider := newMockDNSProvider()
				presents := 0
				provider.presentFunc = func(context.Context, string, string, string) error {
					if presents++; presents == 1 {
						return errors.New("present failed")
					}
					return nil
				}
				provider.cleanupFunc = func(ctx context.Context, _, _, _ string) error { return checkCleanupContext(ctx) }
				solver := newTestDNSSolver(t, provider)
				resolver := NewChallengeResolver()
				if err := resolver.RegisterSolver(retryingSolver{solver, func() error { return afterErr }}); err != nil {
					t.Fatal(err)
				}
				err := resolver.SolveWithCleanup(context.Background(), cleanupTestAuthz(), "keyAuth", nil)
				if !errors.Is(err, afterErr) || errors.Is(err, ErrChallengeCleanupFailed) {
					t.Errorf("err = %v, want %v and no cleanup failure", err, afterErr)
				}
				if n := solver.ActiveRecordCount(); n != 0 {
					t.Errorf("%d records tracked, want 0", n)
				}
			})
		})
	}
}

// TestDNSSolver_PropagationTimeoutNamesLastError: when the time of the
// propagation check itself runs out, the error is a timeout that names what
// the last query reported.
func TestDNSSolver_PropagationTimeoutNamesLastError(t *testing.T) {
	solver := newTestDNSSolver(t, newMockDNSProvider(),
		WithPropagationCheck(20*time.Millisecond, 5*time.Millisecond),
		WithNameservers([]string{unusableNameserver}))
	err := solver.Solve(context.Background(), "example.com", &acme.Challenge{Type: "dns-01", Token: "token"}, "keyAuth")
	if !errors.Is(err, caerrors.ChallengeTimeout) || !strings.Contains(err.Error(), "no-port") {
		t.Errorf("err = %v, want a timeout that names the nameserver's failure", err)
	}
}

// TestSolveWithCleanup_AfterSolveChangesAuthorization: the domain that is
// cleaned up is the one that was solved.
func TestSolveWithCleanup_AfterSolveChangesAuthorization(t *testing.T) {
	solver := newMockSolver("dns-01")
	var cleaned string
	solver.cleanupFunc = func(_ context.Context, domain string, _ *acme.Challenge) error {
		cleaned = domain
		return nil
	}
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	authz := cleanupTestAuthz()
	err := resolver.SolveWithCleanup(context.Background(), authz, "keyAuth", func(context.Context, *acme.Challenge) error {
		*authz = acme.Authorization{Identifier: acme.AuthzID{Type: "dns", Value: "changed.example"}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if cleaned != "example.com" {
		t.Errorf("cleaned up %q, want example.com", cleaned)
	}
	if n := len(resolver.outstanding); n != 0 {
		t.Errorf("%d challenges outstanding, want 0", n)
	}
}

// TestSolveWithCleanup_AfterSolveChangesChallenge: what is cleaned up is the
// challenge that was solved, whatever afterSolve made of it.
func TestSolveWithCleanup_AfterSolveChangesChallenge(t *testing.T) {
	provider := newMockDNSProvider()
	solver := newTestDNSSolver(t, provider)
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	err := resolver.SolveWithCleanup(context.Background(), cleanupTestAuthz(), "keyAuth",
		func(_ context.Context, challenge *acme.Challenge) error {
			challenge.Token = "changed-token"
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	want := []cleanupCall{{
		domain: "example.com", fqdn: "_acme-challenge.example.com.", value: ComputeDNS01ChallengeValue("keyAuth"),
	}}
	if calls := provider.getCleanupCalls(); !slices.Equal(calls, want) {
		t.Errorf("cleanup calls = %+v, want %+v", calls, want)
	}
	if n := solver.ActiveRecordCount() + len(resolver.outstanding); n != 0 {
		t.Errorf("%d records and challenges left, want 0", n)
	}
}

// TestCrossSignWithChallenge_CleansUpOnFailure: a challenge that was set up is
// cleaned up once, however its authorization ends, and also when its setup
// failed after it had created something.
func TestCrossSignWithChallenge_CleansUpOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		refuse   bool
		setupErr error
		// validate is what the server's validation does; end ends the
		// caller's context.
		validate func(end func()) error
		wantErr  string
		want     []string
	}{
		{name: "setup fails", setupErr: errors.New("no port"), wantErr: "challenge setup failed", want: []string{"http-01"}},
		{name: "accept fails", refuse: true, wantErr: "failed to accept challenge", want: []string{"http-01"}},
		{
			name:     "validation fails",
			validate: func(func()) error { return errors.New("refused") },
			wantErr:  "failed to wait for authorization", want: []string{"http-01"},
		},
		{
			name:     "caller ends",
			validate: func(end func()) error { end(); return nil },
			wantErr:  context.Canceled.Error(), want: []string{"http-01"},
		},
		{name: "authorization valid", want: []string{"http-01"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			server := newOrderTestServer(t, "pending", func() error {
				if tc.validate == nil {
					return nil
				}
				return tc.validate(cancel)
			})
			client, _ := orderTestClient(t, server)
			if tc.refuse {
				refuseAccept(client)
			}
			certDER, csrDER, _ := createTestCertAndCSR(t, "a.example", []string{"a.example"}, nil)

			var cleaned []string
			live := false
			_, err := client.CrossSignWithChallenge(ctx, csrDER, certDER,
				func(string, string, string) error { live = true; return tc.setupErr },
				func(challengeType string) { live = false; cleaned = append(cleaned, challengeType) })
			if live {
				t.Error("what the setup created is still there")
			}
			if tc.wantErr == "" && err != nil {
				t.Errorf("CrossSignWithChallenge: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("err = %v, want it to say %q", err, tc.wantErr)
			}
			if !slices.Equal(cleaned, tc.want) {
				t.Errorf("cleaned up %q, want %q", cleaned, tc.want)
			}
		})
	}
}

// TestRequestCertificate_CleanupOnAcceptFailure: a challenge the server
// refuses to take is cleaned up, whether the caller or the client set it up.
func TestRequestCertificate_CleanupOnAcceptFailure(t *testing.T) {
	// request returns the channel that received the responder the client started.
	request := func(t *testing.T, req *CertificateRequest) <-chan *http01.Responder {
		t.Helper()
		client, _ := orderTestClient(t, newOrderTestServer(t, "pending", nil))
		responders := make(chan *http01.Responder, 1)
		client.http01Responders = responders
		refuseAccept(client)
		req.AuthzType, req.AuthzValue, req.ChallengeType = "dns", "a.example", "http-01"
		req.CSR = renewTestCSR(t, renewTestKey(t), "a.example")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := client.RequestCertificate(ctx, req)
		if err == nil || !strings.Contains(err.Error(), "failed to accept challenge") {
			t.Fatalf("err = %v, want the accept failure", err)
		}
		return responders
	}

	t.Run("caller's challenge", func(t *testing.T) {
		var steps []string
		request(t, &CertificateRequest{
			ChallengeSetup:   func(string, string, string) error { steps = append(steps, "setup"); return nil },
			ChallengeCleanup: func(string) { steps = append(steps, "cleanup") },
		})
		if want := []string{"setup", "cleanup"}; !slices.Equal(steps, want) {
			t.Errorf("steps = %q, want %q", steps, want)
		}
	})

	t.Run("client's responder", func(t *testing.T) {
		select {
		case responder := <-request(t, &CertificateRequest{HTTP01Addr: "127.0.0.1:0"}):
			assertStopped(t, responder)
		default:
			t.Fatal("the client started no http-01 responder")
		}
	})
}
