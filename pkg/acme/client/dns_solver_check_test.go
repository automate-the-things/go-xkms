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
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// DNS Solver CheckDNS Tests - exercises authoritative and public DNS checks
// =============================================================================

func TestCheckDNSFromAuthoritative_Success(t *testing.T) {
	// The nameserver lookup succeeds and the value is not published, which is
	// what this test is about. Both are injected: resolving a real domain here
	// made the Unit Tests gate depend on the public internet (go-xkms#243).
	checkFunc := CheckDNSFromAuthoritative(
		WithNameserverLookup(staticNameservers("ns1.example-authoritative.test:53")),
		WithPropagationQuery(propagationResult(false)),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.example.test.", "fake-value-that-wont-exist")

	// We expect an error because the value won't match
	require.Error(t, err)
	// The function successfully got authoritative nameservers and tried to check
	assert.ErrorIs(t, err, ErrDNSRecordNotPresent)
}

func TestCheckDNSFromAuthoritative_InvalidDomain(t *testing.T) {
	checkFunc := CheckDNSFromAuthoritative(WithNameserverLookup(failingNameservers()))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// A domain with no authoritative nameservers.
	err := checkFunc(ctx, "_acme-challenge.this-domain-definitely-does-not-exist-xyz-abc-123.", "test-value")

	// Should fail to get authoritative nameservers
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to get authoritative nameservers")
}

func TestCheckDNSFromPublic_NotPresent(t *testing.T) {
	checkFunc := CheckDNSFromPublic(WithPropagationQuery(propagationResult(false)))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.example.test.", "unique-test-value-xyz-12345")

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSRecordNotPresent)
}

func TestCheckDNSFromNameservers_NotPresent(t *testing.T) {
	checkFunc := CheckDNSFromNameservers(
		[]string{"8.8.8.8:53", "1.1.1.1:53"},
		WithPropagationQuery(propagationResult(false)),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.example.test.", "unique-test-value-xyz-67890")

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSRecordNotPresent)
}

func TestCheckDNSFromNameservers_EmptyList(t *testing.T) {
	// An empty nameserver list makes the real query fall back to the package
	// defaults, i.e. the public internet, so the query is supplied here. What
	// is under test is that the pre-check surfaces a failure either way.
	checkFunc := CheckDNSFromNameservers([]string{},
		WithPropagationQuery(propagationResult(false)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.example.test.", "test-value")

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSRecordNotPresent)
}

func TestGetAuthoritativeNameservers_Success(t *testing.T) {
	// Resolver supplied: this asserts the port suffix this function appends,
	// not that a third party's domain resolves from the runner (go-xkms#243).
	servers, err := authoritativeNameservers("_acme-challenge.example.test.",
		func(string) ([]*net.NS, error) {
			return []*net.NS{{Host: "ns1.example.test."}}, nil
		}, DefaultDNSPort)
	require.NoError(t, err)
	assert.Equal(t, []string{"ns1.example.test.:53"}, servers)
}

// TestGetAuthoritativeNameservers_UsesTheGivenPort proves the port is the
// caller's, not a literal: every nameserver host is joined with it (#140).
func TestGetAuthoritativeNameservers_UsesTheGivenPort(t *testing.T) {
	servers, err := authoritativeNameservers("_acme-challenge.example.test.",
		func(string) ([]*net.NS, error) {
			return []*net.NS{{Host: "ns1.example.test."}, {Host: "ns2.example.test."}}, nil
		}, "5353")
	require.NoError(t, err)
	assert.Equal(t, []string{"ns1.example.test.:5353", "ns2.example.test.:5353"}, servers)
}

// TestCheckDNSFromAuthoritative_NameserverPortReachesTheDefaultLookup proves
// WithNameserverPort threads through to the addresses the propagation query
// receives, with DefaultDNSPort when the option is absent or empty.
func TestCheckDNSFromAuthoritative_NameserverPortReachesTheDefaultLookup(t *testing.T) {
	resolver := func(string) ([]*net.NS, error) {
		return []*net.NS{{Host: "ns1.example.test."}}, nil
	}
	cases := []struct {
		name string
		opts []DNSCheckOption
		want []string
	}{
		{"configured port", []DNSCheckOption{WithNameserverPort("5353")}, []string{"ns1.example.test.:5353"}},
		{"default port", nil, []string{"ns1.example.test.:53"}},
		{"empty port keeps the default", []DNSCheckOption{WithNameserverPort("")}, []string{"ns1.example.test.:53"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var queried []string
			capture := func(_ context.Context, _, _ string, nameservers []string) (bool, error) {
				queried = nameservers
				return true, nil
			}
			opts := append([]DNSCheckOption{withNSResolver(resolver), WithPropagationQuery(capture)}, tc.opts...)
			checkFunc := CheckDNSFromAuthoritative(opts...)
			require.NoError(t, checkFunc(context.Background(), "_acme-challenge.example.test.", "value"))
			assert.Equal(t, tc.want, queried)
		})
	}
}

// TestCheckDNSFromAuthoritative_ExplicitLookupIgnoresThePort proves that a
// caller-supplied lookup returns complete addresses and is not re-ported.
func TestCheckDNSFromAuthoritative_ExplicitLookupIgnoresThePort(t *testing.T) {
	var queried []string
	capture := func(_ context.Context, _, _ string, nameservers []string) (bool, error) {
		queried = nameservers
		return true, nil
	}
	checkFunc := CheckDNSFromAuthoritative(
		WithNameserverPort("5353"),
		WithNameserverLookup(staticNameservers("ns1.example.test:8053")),
		WithPropagationQuery(capture),
	)
	require.NoError(t, checkFunc(context.Background(), "_acme-challenge.example.test.", "value"))
	assert.Equal(t, []string{"ns1.example.test:8053"}, queried)
}

func TestGetAuthoritativeNameservers_NonExistentDomain(t *testing.T) {
	_, err := authoritativeNameservers("_acme-challenge.this-domain-definitely-does-not-exist-abc-123.",
		func(string) ([]*net.NS, error) { return nil, errors.New("no such host") }, DefaultDNSPort)
	require.Error(t, err)
}

// =============================================================================
// DNS Solver Tests (dns_solver.go)
// =============================================================================

func TestCheckDNSFunctions_Coverage90(t *testing.T) {
	t.Run("CheckDNSFromAuthoritative returns function", func(t *testing.T) {
		fn := CheckDNSFromAuthoritative()
		if fn == nil {
			t.Error("expected non-nil function")
		}
	})

	t.Run("CheckDNSFromPublic returns function", func(t *testing.T) {
		fn := CheckDNSFromPublic()
		if fn == nil {
			t.Error("expected non-nil function")
		}
	})

	t.Run("CheckDNSFromNameservers returns function", func(t *testing.T) {
		fn := CheckDNSFromNameservers([]string{"8.8.8.8:53"})
		if fn == nil {
			t.Error("expected non-nil function")
		}
	})
}

// =============================================================================
// DNS Solver CheckDNSFromAuthoritative Error Path
// =============================================================================

func TestCheckDNSFromAuthoritative_PropagationCheckErrorCoverageFinal(t *testing.T) {
	checkFunc := CheckDNSFromAuthoritative(WithNameserverLookup(failingNameservers()))

	// Use a completely invalid domain that will fail NS lookup
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.invalid-domain-12345.test.", "test-value")
	if err == nil {
		t.Error("expected error for invalid domain")
	}
}

func TestCheckDNSFromPublic_PropagationCheckErrorCoverageFinal(t *testing.T) {
	checkFunc := CheckDNSFromPublic(WithPropagationQuery(propagationResult(false)))

	// Use a domain that definitely doesn't have the TXT record
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.nonexistent-test-domain.example.", "expected-value")
	// Should return ErrDNSRecordNotPresent or propagation error
	if err == nil {
		t.Error("expected error for nonexistent record")
	}
}

// =============================================================================
// DNS Solver CheckDNSFromNameservers
// =============================================================================

func TestCheckDNSFromNameservers_NotPresentCoverageFinal(t *testing.T) {
	// Test with a domain that won't have our expected TXT record
	nameservers := []string{"8.8.8.8:53"}
	checkFunc := CheckDNSFromNameservers(nameservers, WithPropagationQuery(propagationResult(false)))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.nonexistent-domain-test.example.com.", "expected-value")
	// Should return ErrDNSRecordNotPresent since the record doesn't exist
	if err == nil {
		t.Error("expected error for nonexistent record")
	}
}

func TestCheckDNSFromNameservers_ErrorCoverageFinal(t *testing.T) {
	// Test with invalid nameserver that will cause an error
	nameservers := []string{"192.0.2.1:53"} // TEST-NET-1, won't respond
	checkFunc := CheckDNSFromNameservers(nameservers, WithPropagationQuery(propagationFailure()))

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.test.example.", "test-value")
	// Should return an error (either timeout or connection refused)
	if err == nil {
		t.Error("expected error for unreachable nameserver")
	}
}

// =============================================================================
// DNS Solver Tests
// =============================================================================

func TestCoveragePush_CheckDNSFromAuthoritative_Error(t *testing.T) {
	checkFunc := CheckDNSFromAuthoritative(WithNameserverLookup(failingNameservers()))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	// This will fail to get authoritative nameservers for invalid domain
	err := checkFunc(ctx, "_acme-challenge.invalid-domain-xyz-123.", "test-value")
	require.Error(t, err)
}

func TestCoveragePush_CheckDNSFromPublic_RecordNotPresent(t *testing.T) {
	checkFunc := CheckDNSFromPublic(WithPropagationQuery(propagationResult(false)))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Query for a non-existent ACME challenge record
	err := checkFunc(ctx, "_acme-challenge.example.test.", "non-existent-value-xyz-123")
	// Should return error because record doesn't exist with that value
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSRecordNotPresent)
}

func TestCoveragePush_CheckDNSFromNameservers_Success(t *testing.T) {
	checkFunc := CheckDNSFromNameservers([]string{"8.8.8.8:53"},
		WithPropagationQuery(propagationResult(false)))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Query for a non-existent ACME challenge record
	err := checkFunc(ctx, "_acme-challenge.example.test.", "non-existent-value-xyz-123")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSRecordNotPresent)
}

func TestCoveragePush_GetAuthoritativeNameservers_ValidDomain(t *testing.T) {
	// The resolver is supplied, so this asserts what the function actually
	// does -- strip the _acme-challenge label and the trailing dot before
	// looking up, then append the DNS port -- rather than asserting that a
	// third party's domain resolves from the runner (go-xkms#243).
	var asked string
	servers, err := authoritativeNameservers("_acme-challenge.example.test.",
		func(name string) ([]*net.NS, error) {
			asked = name
			return []*net.NS{{Host: "ns1.example.test."}, {Host: "ns2.example.test."}}, nil
		}, DefaultDNSPort)

	require.NoError(t, err)
	assert.Equal(t, "example.test", asked,
		"the _acme-challenge label and the trailing dot must be stripped before the lookup")
	assert.Equal(t, []string{"ns1.example.test.:53", "ns2.example.test.:53"}, servers)
}

func TestCoveragePush_GetAuthoritativeNameservers_InvalidDomain(t *testing.T) {
	// A domain whose NS lookup fails: the error is returned unwrapped.
	wantErr := errors.New("no such host")
	_, err := authoritativeNameservers("_acme-challenge.invalid-domain-xyz-123-abc.",
		func(string) ([]*net.NS, error) { return nil, wantErr }, DefaultDNSPort)

	require.ErrorIs(t, err, wantErr)
}

func TestCoveragePush_GetAuthoritativeNameservers_NoNameservers(t *testing.T) {
	// A lookup that succeeds but answers with nothing must be an error, not an
	// empty list a caller would then query zero servers with.
	_, err := authoritativeNameservers("_acme-challenge.example.test.",
		func(string) ([]*net.NS, error) { return nil, nil }, DefaultDNSPort)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no nameservers found")
}
