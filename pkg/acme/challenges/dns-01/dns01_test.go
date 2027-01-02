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

package dns01

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers"
)

// Mock implementations for testing

type mockDNSService struct {
	zones     map[string]*mockZone
	saveError error
	zoneError error
}

type mockZone struct {
	domain  string
	records map[string]*txtRecord
}

func (m *mockDNSService) Zone(domain string) (DNSZone, error) {
	if m.zoneError != nil {
		return nil, m.zoneError
	}
	if zone, ok := m.zones[domain]; ok {
		return zone, nil
	}
	// Auto-create zone if it doesn't exist
	zone := &mockZone{
		domain:  domain,
		records: make(map[string]*txtRecord),
	}
	m.zones[domain] = zone
	return zone, nil
}

func (m *mockDNSService) Save(zone DNSZone) error {
	if m.saveError != nil {
		return m.saveError
	}
	return nil
}

func (m *mockZone) AddTXTRecord(record TXTRecord) {
	if txt, ok := record.(*txtRecord); ok {
		m.records[txt.name] = txt
	}
}

func (m *mockZone) RemoveTXTRecord(name string) {
	delete(m.records, name)
}

// mockResolver implements a custom DNS resolver for testing. Its records
// are keyed by relative name; a lookup must name the record absolutely,
// with its trailing dot, or it is refused (review go-xkms#3629: a relative
// name is also tried under the resolver's search domains). queried holds
// every name looked up.
type mockResolver struct {
	records   map[string][]string
	lookupErr error
	queried   []string
}

func (m *mockResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	m.queried = append(m.queried, name)
	if m.lookupErr != nil {
		return nil, m.lookupErr
	}
	if !strings.HasSuffix(name, ".") {
		return nil, fmt.Errorf("mock resolver: %q is a relative name", name)
	}
	if records, ok := m.records[strings.TrimSuffix(name, ".")]; ok {
		return records, nil
	}
	return []string{}, nil
}

// TestVerifyRecord_ReadsOnly: the server's dns-01 check needs no DNS
// service and writes no zone, so a publisher whose record is served by
// any DNS provider is verified (review finding 2 of go-xkms#3629).
func TestVerifyRecord_ReadsOnly(t *testing.T) {
	keyAuth := "token.thumbprint"
	sha := sha256.Sum256([]byte(keyAuth))
	expected := base64.RawURLEncoding.EncodeToString(sha[:])
	resolver := &mockResolver{records: map[string][]string{
		"_acme-challenge.publisher.example.com": {"unrelated", expected},
	}}

	t.Cleanup(func() { SetDNSService(nil) })

	SetDNSService(nil)
	if err := VerifyRecord(resolver, "publisher.example.com", "", "token", keyAuth); err != nil {
		t.Fatalf("VerifyRecord() without a DNS service = %v, want nil", err)
	}

	// A DNS service that holds no zone for the name is never consulted.
	SetDNSService(&mockDNSService{zones: map[string]*mockZone{}, zoneError: errors.New("no such zone")})
	if err := VerifyRecord(resolver, "publisher.example.com", "", "token", keyAuth); err != nil {
		t.Fatalf("VerifyRecord() with an unrelated DNS service = %v, want nil", err)
	}

	if err := VerifyRecord(resolver, "publisher.example.com", "", "token", "other.thumbprint"); !errors.Is(err, ErrChallengeFailed) {
		t.Fatalf("VerifyRecord() with no matching record = %v, want ErrChallengeFailed", err)
	}
	failing := &mockResolver{lookupErr: errors.New("servfail")}
	if err := VerifyRecord(failing, "publisher.example.com", "", "token", keyAuth); err == nil {
		t.Fatal("VerifyRecord() with a failing lookup = nil, want an error")
	}
}

// TestVerifyRecord_LooksUpAbsoluteName: the TXT lookup names
// _acme-challenge.<domain> with its trailing dot, so a resolver search
// domain is never appended and a record under it never validates the name;
// a domain given with its trailing dot is not doubled (review go-xkms#3629).
func TestVerifyRecord_LooksUpAbsoluteName(t *testing.T) {
	keyAuth := "token.thumbprint"
	sha := sha256.Sum256([]byte(keyAuth))
	expected := base64.RawURLEncoding.EncodeToString(sha[:])

	for _, domain := range []string{"publisher.example.com", "publisher.example.com."} {
		resolver := &mockResolver{records: map[string][]string{
			"_acme-challenge.publisher.example.com": {expected},
		}}
		if err := VerifyRecord(resolver, domain, "", "token", keyAuth); err != nil {
			t.Fatalf("VerifyRecord(%q) = %v, want nil", domain, err)
		}
		if want := []string{"_acme-challenge.publisher.example.com."}; len(resolver.queried) != 1 || resolver.queried[0] != want[0] {
			t.Fatalf("VerifyRecord(%q) looked up %q, want %q", domain, resolver.queried, want)
		}
	}

	// The matching record exists only under a search domain: the absolute
	// lookup does not reach it.
	searched := &mockResolver{records: map[string][]string{
		"_acme-challenge.publisher.example.com.corp.example": {expected},
	}}
	if err := VerifyRecord(searched, "publisher.example.com", "", "token", keyAuth); !errors.Is(err, ErrChallengeFailed) {
		t.Fatalf("VerifyRecord() with the record only under a search domain = %v, want ErrChallengeFailed", err)
	}
}

// mockProvider implements providers.Provider for testing
type mockProvider struct {
	presentErr error
	cleanupErr error
	presentFn  func(ctx context.Context, domain, fqdn, value string) error
	cleanupFn  func(ctx context.Context, domain, fqdn, value string) error
}

func (m *mockProvider) Present(ctx context.Context, domain, fqdn, value string) error {
	if m.presentFn != nil {
		return m.presentFn(ctx, domain, fqdn, value)
	}
	return m.presentErr
}

func (m *mockProvider) CleanUp(ctx context.Context, domain, fqdn, value string) error {
	if m.cleanupFn != nil {
		return m.cleanupFn(ctx, domain, fqdn, value)
	}
	return m.cleanupErr
}

func TestSetDNSService(t *testing.T) {
	service := &mockDNSService{
		zones: make(map[string]*mockZone),
	}

	SetDNSService(service)

	if DNSService != service {
		t.Error("SetDNSService() did not set the DNS service correctly")
	}
}

func TestVerify_Success(t *testing.T) {
	keyAuth := "test-token.test-thumbprint"
	sha := sha256.Sum256([]byte(keyAuth))
	expected := base64.RawURLEncoding.EncodeToString(sha[:])

	// Setup mock DNS service
	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	// Pre-populate the zone with the challenge record
	zone := &mockZone{
		domain:  "example.com",
		records: make(map[string]*txtRecord),
	}
	zone.records["_acme-challenge.example.com."] = &txtRecord{
		name:  "_acme-challenge.example.com.",
		value: expected,
		ttl:   300,
	}
	dnsService.zones["example.com"] = zone

	// Create a resolver that returns the expected TXT record
	resolver := &mockResolver{
		records: map[string][]string{
			"_acme-challenge.example.com": {expected},
		},
	}

	err := Verify(resolver, "example.com", "", "", keyAuth)
	if err != nil {
		t.Errorf("Verify() failed: %v", err)
	}

	// Verify the record was removed
	if _, exists := zone.records["_acme-challenge.example.com."]; exists {
		t.Error("Verify() should have removed the TXT record after successful verification")
	}
}

func TestVerify_ChallengeFailed(t *testing.T) {
	keyAuth := "test-token.test-thumbprint"

	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	// Create a resolver that returns a different TXT record
	resolver := &mockResolver{
		records: map[string][]string{
			"_acme-challenge.example.com": {"wrong-value"},
		},
	}

	err := Verify(resolver, "example.com", "", "", keyAuth)
	if err != ErrChallengeFailed {
		t.Errorf("Verify() should return ErrChallengeFailed, got: %v", err)
	}
}

func TestVerify_DNSServiceNotInitialized(t *testing.T) {
	// Clear the DNS service
	SetDNSService(nil)

	resolver := net.DefaultResolver

	err := Verify(resolver, "example.com", "", "", "keyauth")
	if err != ErrDNSServiceNotInitialized {
		t.Errorf("Verify() should return ErrDNSServiceNotInitialized, got: %v", err)
	}
}

func TestVerify_DNSLookupError(t *testing.T) {
	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	// Create a resolver that returns an error
	resolver := &mockResolver{
		lookupErr: errors.New("DNS lookup failed"),
	}

	err := Verify(resolver, "example.com", "", "", "keyauth")
	if err == nil {
		t.Error("Verify() should fail when DNS lookup fails")
	}
	if !strings.Contains(err.Error(), "failed to query DNS TXT records") {
		t.Errorf("Expected DNS query error, got: %v", err)
	}
}

func TestVerify_ZoneRetrievalError(t *testing.T) {
	keyAuth := "test-token.test-thumbprint"
	sha := sha256.Sum256([]byte(keyAuth))
	expected := base64.RawURLEncoding.EncodeToString(sha[:])

	dnsService := &mockDNSService{
		zones:     make(map[string]*mockZone),
		zoneError: errors.New("zone retrieval failed"),
	}
	SetDNSService(dnsService)

	resolver := &mockResolver{
		records: map[string][]string{
			"_acme-challenge.example.com": {expected},
		},
	}

	err := Verify(resolver, "example.com", "", "", keyAuth)
	if err == nil {
		t.Error("Verify() should fail when zone retrieval fails")
	}
}

func TestVerify_ZoneSaveError(t *testing.T) {
	keyAuth := "test-token.test-thumbprint"
	sha := sha256.Sum256([]byte(keyAuth))
	expected := base64.RawURLEncoding.EncodeToString(sha[:])

	dnsService := &mockDNSService{
		zones:     make(map[string]*mockZone),
		saveError: errors.New("zone save failed"),
	}
	SetDNSService(dnsService)

	resolver := &mockResolver{
		records: map[string][]string{
			"_acme-challenge.example.com": {expected},
		},
	}

	err := Verify(resolver, "example.com", "", "", keyAuth)
	if err == nil {
		t.Error("Verify() should fail when zone save fails")
	}
}

func TestSetup_Success(t *testing.T) {
	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	challengeToken := "test-challenge-token"
	authzValue := "example.com"

	err := Setup(challengeToken, authzValue)
	if err != nil {
		t.Errorf("Setup() failed: %v", err)
	}

	// Verify the zone was created and record was added
	zone, ok := dnsService.zones["example.com"]
	if !ok {
		t.Fatal("Setup() should have created the zone")
	}

	record, ok := zone.records["_acme-challenge.example.com."]
	if !ok {
		t.Fatal("Setup() should have added the TXT record")
	}

	if record.value != challengeToken {
		t.Errorf("Expected record value %q, got %q", challengeToken, record.value)
	}

	if record.ttl != 300 {
		t.Errorf("Expected TTL 300, got %d", record.ttl)
	}
}

func TestSetup_WithTrailingDot(t *testing.T) {
	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	challengeToken := "test-challenge-token"
	authzValue := "example.com." // Already has trailing dot

	err := Setup(challengeToken, authzValue)
	if err != nil {
		t.Errorf("Setup() failed: %v", err)
	}

	zone, ok := dnsService.zones["example.com"]
	if !ok {
		t.Fatal("Setup() should have created the zone")
	}

	// Should still have only one trailing dot
	_, ok = zone.records["_acme-challenge.example.com."]
	if !ok {
		t.Error("Setup() should handle trailing dot correctly")
	}
}

func TestSetup_DNSServiceNotInitialized(t *testing.T) {
	SetDNSService(nil)

	err := Setup("token", "example.com")
	if err != ErrDNSServiceNotInitialized {
		t.Errorf("Setup() should return ErrDNSServiceNotInitialized, got: %v", err)
	}
}

func TestSetup_ZoneRetrievalError(t *testing.T) {
	dnsService := &mockDNSService{
		zones:     make(map[string]*mockZone),
		zoneError: errors.New("zone retrieval failed"),
	}
	SetDNSService(dnsService)

	err := Setup("token", "example.com")
	if err == nil {
		t.Error("Setup() should fail when zone retrieval fails")
	}
}

func TestSetup_ZoneSaveError(t *testing.T) {
	dnsService := &mockDNSService{
		zones:     make(map[string]*mockZone),
		saveError: errors.New("zone save failed"),
	}
	SetDNSService(dnsService)

	err := Setup("token", "example.com")
	if err == nil {
		t.Error("Setup() should fail when zone save fails")
	}
}

func TestSetup_InvalidDomain(t *testing.T) {
	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	err := Setup("token", "com")
	if err == nil {
		t.Error("Setup() should fail with invalid domain")
	}
	if !strings.Contains(err.Error(), "invalid domain name") {
		t.Errorf("Expected 'invalid domain name' error, got: %v", err)
	}
}

func TestParseDomain(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
		wantErr  bool
	}{
		{
			name:     "simple domain",
			input:    "example.com",
			expected: "example.com",
			wantErr:  false,
		},
		{
			name:     "subdomain",
			input:    "www.example.com",
			expected: "example.com",
			wantErr:  false,
		},
		{
			name:     "deep subdomain",
			input:    "api.staging.example.com",
			expected: "example.com",
			wantErr:  false,
		},
		{
			name:     "with trailing dot",
			input:    "example.com.",
			expected: "example.com",
			wantErr:  false,
		},
		{
			name:     "invalid domain",
			input:    "com",
			expected: "",
			wantErr:  true,
		},
		{
			name:     "empty string",
			input:    "",
			expected: "",
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := parseDomain(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("parseDomain() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if result != tt.expected {
				t.Errorf("parseDomain() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestNewTXTRecord(t *testing.T) {
	name := "_acme-challenge.example.com"
	value := "test-value"
	ttl := uint32(300)

	record := NewTXTRecord(name, value, ttl)

	if record.Name() != name {
		t.Errorf("Expected name %q, got %q", name, record.Name())
	}

	if record.Value() != value {
		t.Errorf("Expected value %q, got %q", value, record.Value())
	}

	if record.TTL() != ttl {
		t.Errorf("Expected TTL %d, got %d", ttl, record.TTL())
	}
}

func TestVerify_Integration(t *testing.T) {
	// This test simulates a full dns-01 challenge flow
	keyAuth := "integration-token.integration-thumbprint"
	sha := sha256.Sum256([]byte(keyAuth))
	expected := base64.RawURLEncoding.EncodeToString(sha[:])

	// Setup DNS service
	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	// Setup the challenge
	err := Setup(expected, "test.example.com")
	if err != nil {
		t.Fatalf("Setup() failed: %v", err)
	}

	// Verify the record was created
	zone, ok := dnsService.zones["example.com"]
	if !ok {
		t.Fatal("Zone was not created")
	}

	recordName := "_acme-challenge.test.example.com."
	if _, ok := zone.records[recordName]; !ok {
		t.Fatal("TXT record was not created")
	}

	// Simulate DNS resolver returning the record
	resolver := &mockResolver{
		records: map[string][]string{
			"_acme-challenge.test.example.com": {expected},
		},
	}

	// Verify the challenge
	err = Verify(resolver, "test.example.com", "", "", keyAuth)
	if err != nil {
		t.Errorf("Verify() failed: %v", err)
	}

	if _, exists := zone.records[recordName]; exists {
		t.Error("Verify() left the TXT record Setup() created")
	}
}

// TestVerify_RemovesTheRecordItSet: Verify takes the record out of the zone and
// under the name Setup put it in, whatever form the domain is written in.
func TestVerify_RemovesTheRecordItSet(t *testing.T) {
	const keyAuth = "remove-token.remove-thumbprint"
	sha := sha256.Sum256([]byte(keyAuth))
	value := base64.RawURLEncoding.EncodeToString(sha[:])

	for _, domain := range []string{"example.com", "www.example.com", "a.b.example.com", "www.example.com."} {
		t.Run(domain, func(t *testing.T) {
			dnsService := &mockDNSService{zones: make(map[string]*mockZone)}
			SetDNSService(dnsService)
			t.Cleanup(func() { SetDNSService(nil) })

			if err := Setup(value, domain); err != nil {
				t.Fatalf("Setup() failed: %v", err)
			}
			zone := dnsService.zones["example.com"]
			if zone == nil || len(zone.records) != 1 {
				t.Fatalf("Setup() zones = %v, want one record in example.com", dnsService.zones)
			}
			zone.records["_acme-challenge.other.example.com."] = &txtRecord{name: "_acme-challenge.other.example.com."}

			resolver := &mockResolver{records: map[string][]string{
				strings.TrimSuffix(challengeRecordFQDN(domain), "."): {value},
			}}
			if err := Verify(resolver, domain, "", "", keyAuth); err != nil {
				t.Fatalf("Verify() failed: %v", err)
			}

			if _, exists := zone.records[challengeRecordFQDN(domain)]; exists {
				t.Error("Verify() left the TXT record Setup() created")
			}
			if len(zone.records) != 1 {
				t.Errorf("Verify() left records %v, want only the other name's", zone.records)
			}
			if len(dnsService.zones) != 1 {
				t.Errorf("Verify() asked for zones %v, want only the one Setup() used", dnsService.zones)
			}
		})
	}
}

// Tests for SetupWithProvider

func TestSetupWithProvider_Success(t *testing.T) {
	ctx := context.Background()
	domain := "example.com"
	challengeToken := "test-challenge-token"

	var capturedDomain, capturedFQDN, capturedValue string
	provider := &mockProvider{
		presentFn: func(ctx context.Context, domain, fqdn, value string) error {
			capturedDomain = domain
			capturedFQDN = fqdn
			capturedValue = value
			return nil
		},
	}

	err := SetupWithProvider(ctx, provider, domain, challengeToken)
	if err != nil {
		t.Errorf("SetupWithProvider() failed: %v", err)
	}

	if capturedDomain != domain {
		t.Errorf("Expected domain %q, got %q", domain, capturedDomain)
	}

	expectedFQDN := "_acme-challenge.example.com."
	if capturedFQDN != expectedFQDN {
		t.Errorf("Expected FQDN %q, got %q", expectedFQDN, capturedFQDN)
	}

	if capturedValue != challengeToken {
		t.Errorf("Expected value %q, got %q", challengeToken, capturedValue)
	}
}

func TestSetupWithProvider_NilProvider(t *testing.T) {
	ctx := context.Background()

	err := SetupWithProvider(ctx, nil, "example.com", "token")
	if err != ErrProviderNotConfigured {
		t.Errorf("SetupWithProvider() should return ErrProviderNotConfigured, got: %v", err)
	}
}

func TestSetupWithProvider_ProviderError(t *testing.T) {
	ctx := context.Background()
	expectedErr := errors.New("provider present failed")

	provider := &mockProvider{
		presentErr: expectedErr,
	}

	err := SetupWithProvider(ctx, provider, "example.com", "token")
	if err != expectedErr {
		t.Errorf("SetupWithProvider() should return provider error, got: %v", err)
	}
}

// Tests for CleanupWithProvider

func TestCleanupWithProvider_Success(t *testing.T) {
	ctx := context.Background()
	domain := "example.com"
	challengeToken := "test-challenge-token"

	var capturedDomain, capturedFQDN, capturedValue string
	provider := &mockProvider{
		cleanupFn: func(ctx context.Context, domain, fqdn, value string) error {
			capturedDomain = domain
			capturedFQDN = fqdn
			capturedValue = value
			return nil
		},
	}

	err := CleanupWithProvider(ctx, provider, domain, challengeToken)
	if err != nil {
		t.Errorf("CleanupWithProvider() failed: %v", err)
	}

	if capturedDomain != domain {
		t.Errorf("Expected domain %q, got %q", domain, capturedDomain)
	}

	expectedFQDN := "_acme-challenge.example.com."
	if capturedFQDN != expectedFQDN {
		t.Errorf("Expected FQDN %q, got %q", expectedFQDN, capturedFQDN)
	}

	if capturedValue != challengeToken {
		t.Errorf("Expected value %q, got %q", challengeToken, capturedValue)
	}
}

func TestCleanupWithProvider_NilProvider(t *testing.T) {
	ctx := context.Background()

	err := CleanupWithProvider(ctx, nil, "example.com", "token")
	if err != ErrProviderNotConfigured {
		t.Errorf("CleanupWithProvider() should return ErrProviderNotConfigured, got: %v", err)
	}
}

func TestCleanupWithProvider_ProviderError(t *testing.T) {
	ctx := context.Background()
	expectedErr := errors.New("provider cleanup failed")

	provider := &mockProvider{
		cleanupErr: expectedErr,
	}

	err := CleanupWithProvider(ctx, provider, "example.com", "token")
	if err != expectedErr {
		t.Errorf("CleanupWithProvider() should return provider error, got: %v", err)
	}
}

// Tests for GetProvider

func TestGetProvider_Success(t *testing.T) {
	ctx := context.Background()
	testProviderName := "test-provider-for-getprovider"

	// Create a test provider factory
	expectedProvider := &mockProvider{}
	providers.Register(testProviderName, func(ctx context.Context, config interface{}) (providers.Provider, error) {
		return expectedProvider, nil
	})

	provider, err := GetProvider(ctx, testProviderName, nil)
	if err != nil {
		t.Errorf("GetProvider() failed: %v", err)
	}

	if provider != expectedProvider {
		t.Error("GetProvider() returned unexpected provider")
	}
}

func TestGetProvider_NotFound(t *testing.T) {
	ctx := context.Background()

	_, err := GetProvider(ctx, "nonexistent-provider-xyz", nil)
	if err != providers.ErrProviderNotFound {
		t.Errorf("GetProvider() should return ErrProviderNotFound, got: %v", err)
	}
}

func TestGetProvider_FactoryError(t *testing.T) {
	ctx := context.Background()
	testProviderName := "test-provider-factory-error"
	expectedErr := errors.New("factory initialization failed")

	providers.Register(testProviderName, func(ctx context.Context, config interface{}) (providers.Provider, error) {
		return nil, expectedErr
	})

	_, err := GetProvider(ctx, testProviderName, nil)
	if err != expectedErr {
		t.Errorf("GetProvider() should return factory error, got: %v", err)
	}
}

// Tests for ListProviders

func TestListProviders(t *testing.T) {
	// Register a test provider to ensure the list is not empty
	testProviderName := "test-provider-for-list"
	providers.Register(testProviderName, func(ctx context.Context, config interface{}) (providers.Provider, error) {
		return &mockProvider{}, nil
	})

	list := ListProviders()

	if len(list) == 0 {
		t.Error("ListProviders() should return non-empty list")
	}

	// Verify our test provider is in the list
	found := false
	for _, name := range list {
		if name == testProviderName {
			found = true
			break
		}
	}

	if !found {
		t.Errorf("ListProviders() should contain %q", testProviderName)
	}
}

func TestListProviders_ContainsKnownProviders(t *testing.T) {
	// The providers are registered via init() functions, so they should be available
	// This test verifies the function returns a slice even if providers vary
	list := ListProviders()

	// Just verify it returns a valid slice (may be empty in isolated test runs)
	if list == nil {
		t.Error("ListProviders() should not return nil")
	}
}

// Tests for ComputeChallengeValue

func TestComputeChallengeValue(t *testing.T) {
	tests := []struct {
		name    string
		keyAuth string
	}{
		{
			name:    "simple key auth",
			keyAuth: "test-token.test-thumbprint",
		},
		{
			name:    "empty key auth",
			keyAuth: "",
		},
		{
			name:    "complex key auth",
			keyAuth: "abc123.xyz789-QWERTY_asdfgh",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ComputeChallengeValue(tt.keyAuth)

			// Verify by computing expected value manually
			hash := sha256.Sum256([]byte(tt.keyAuth))
			expected := base64.RawURLEncoding.EncodeToString(hash[:])

			if result != expected {
				t.Errorf("ComputeChallengeValue() = %q, want %q", result, expected)
			}
		})
	}
}

func TestComputeChallengeValue_Consistency(t *testing.T) {
	keyAuth := "consistent-token.consistent-thumbprint"

	// Call multiple times and verify same result
	result1 := ComputeChallengeValue(keyAuth)
	result2 := ComputeChallengeValue(keyAuth)
	result3 := ComputeChallengeValue(keyAuth)

	if result1 != result2 || result2 != result3 {
		t.Error("ComputeChallengeValue() should return consistent results for same input")
	}
}

func TestComputeChallengeValue_RFC8555Compliance(t *testing.T) {
	// Test that output is base64url encoded without padding
	keyAuth := "token.thumbprint"
	result := ComputeChallengeValue(keyAuth)

	// Base64url encoding should not contain + or / or =
	if strings.Contains(result, "+") || strings.Contains(result, "/") || strings.Contains(result, "=") {
		t.Error("ComputeChallengeValue() should use base64url encoding without padding")
	}

	// Result should be 43 characters (256 bits / 6 bits per char = 42.67, rounded up to 43)
	if len(result) != 43 {
		t.Errorf("ComputeChallengeValue() result length should be 43, got %d", len(result))
	}
}

func TestVerify_EmptyTXTRecords(t *testing.T) {
	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	// Create a resolver that returns empty TXT records
	resolver := &mockResolver{
		records: map[string][]string{
			"_acme-challenge.example.com": {},
		},
	}

	err := Verify(resolver, "example.com", "", "", "keyauth")
	if err != ErrChallengeFailed {
		t.Errorf("Verify() should return ErrChallengeFailed for empty TXT records, got: %v", err)
	}
}

func TestVerify_MultipleTXTRecords(t *testing.T) {
	keyAuth := "test-token.test-thumbprint"
	sha := sha256.Sum256([]byte(keyAuth))
	expected := base64.RawURLEncoding.EncodeToString(sha[:])

	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	zone := &mockZone{
		domain:  "example.com",
		records: make(map[string]*txtRecord),
	}
	dnsService.zones["example.com"] = zone

	// Resolver returns multiple TXT records, with correct one in the middle
	resolver := &mockResolver{
		records: map[string][]string{
			"_acme-challenge.example.com": {"wrong1", expected, "wrong2"},
		},
	}

	err := Verify(resolver, "example.com", "", "", keyAuth)
	if err != nil {
		t.Errorf("Verify() should succeed when correct value is among multiple TXT records: %v", err)
	}
}

func BenchmarkVerify(b *testing.B) {
	keyAuth := "bench-token.bench-thumbprint"
	sha := sha256.Sum256([]byte(keyAuth))
	expected := base64.RawURLEncoding.EncodeToString(sha[:])

	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	resolver := &mockResolver{
		records: map[string][]string{
			"_acme-challenge.example.com": {expected},
		},
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Re-add the record for each iteration
		zone := &mockZone{
			domain:  "example.com",
			records: make(map[string]*txtRecord),
		}
		zone.records["_acme-challenge.example.com."] = &txtRecord{
			name:  "_acme-challenge.example.com.",
			value: expected,
			ttl:   300,
		}
		dnsService.zones["example.com"] = zone

		_ = Verify(resolver, "example.com", "", "", keyAuth)
	}
}

func BenchmarkSetup(b *testing.B) {
	dnsService := &mockDNSService{
		zones: make(map[string]*mockZone),
	}
	SetDNSService(dnsService)

	challengeToken := "bench-challenge-token"
	authzValue := "example.com"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Setup(challengeToken, authzValue)
	}
}

func BenchmarkComputeChallengeValue(b *testing.B) {
	keyAuth := "bench-token.bench-thumbprint"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ComputeChallengeValue(keyAuth)
	}
}
