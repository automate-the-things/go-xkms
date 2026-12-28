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
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// cleanupTestAuthz is a pending dns-01 authorization for example.com.
func cleanupTestAuthz() *acme.Authorization {
	return &acme.Authorization{
		Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
		Challenges: []*acme.Challenge{{Type: "dns-01", Status: acme.StatusPending, Token: "test-token"}},
	}
}

// checkCleanupContext returns an error unless ctx is one a cleanup can work
// with: still running, and bounded.
func checkCleanupContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("the cleanup context has ended: %w", err)
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("the cleanup context has no deadline")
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

// TestCrossSignWithChallenge_CleansUpOnFailure: a challenge that was set up is
// cleaned up once, however its authorization ends. One whose setup failed was
// not set up, and is not.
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
		{name: "setup fails", setupErr: errors.New("no port"), wantErr: "challenge setup failed"},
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
			_, err := client.CrossSignWithChallenge(ctx, csrDER, certDER,
				func(string, string, string) error { return tc.setupErr },
				func(challengeType string) { cleaned = append(cleaned, challengeType) })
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
	request := func(t *testing.T, req *CertificateRequest) {
		t.Helper()
		client, _ := orderTestClient(t, newOrderTestServer(t, "pending", nil))
		refuseAccept(client)
		req.AuthzType, req.AuthzValue, req.ChallengeType = "dns", "a.example", "http-01"
		req.CSR = renewTestCSR(t, renewTestKey(t), "a.example")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := client.RequestCertificate(ctx, req)
		if err == nil || !strings.Contains(err.Error(), "failed to accept challenge") {
			t.Fatalf("err = %v, want the accept failure", err)
		}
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
		addr := freeLoopbackAddr(t)
		request(t, &CertificateRequest{HTTP01Addr: addr})
		assertNotListening(t, addr)
	})
}
