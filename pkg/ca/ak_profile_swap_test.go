package ca

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const swapAliasName = "swapping-alias"

// swapRegistry answers the first lookup of swapAliasName with before and
// every later lookup with after, as a registry would when another caller
// re-registers the alias while an issuance is in flight. Other names go to
// the wrapped registry.
type swapRegistry struct {
	ProfileRegistry
	mu     sync.Mutex
	calls  int
	before ProfileProvider
	after  ProfileProvider
	err    error
}

func (r *swapRegistry) Get(name string) (ProfileProvider, error) {
	if !strings.EqualFold(strings.TrimSpace(name), swapAliasName) {
		return r.ProfileRegistry.Get(name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.err != nil {
		return nil, r.err
	}
	if r.calls == 1 {
		return r.before, nil
	}
	return r.after, nil
}

func swapKeyAttrs(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            cn,
		StoreType:     types.StoreSoftware,
		KeyType:       types.KeyTypeTLS,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
}

// An alias that turns into an AK profile while the request is in flight is
// either issued under the profile checked first or refused, and a refusal
// leaves no key behind: the profile is resolved once, before any key exists.
func TestIssueCertificateWithProfile_AliasSwappedToAKLeavesNoKey(t *testing.T) {
	c := setupTestCA(t)
	server, err := c.Profiles().Get("server")
	if err != nil {
		t.Fatalf("server profile: %v", err)
	}
	reg := &swapRegistry{ProfileRegistry: c.Profiles(), before: server, after: NewTCGAttestationKeyProfile()}
	c.profiles = reg
	counting := countKeyGenerations(c)

	attrs := swapKeyAttrs("ak-alias-swapped")
	issued, err := c.IssueCertificateWithProfile(context.Background(), &CertificateRequest{
		TenantID:      testTenant,
		Subject:       Subject{CommonName: attrs.CN},
		Valid:         365,
		KeyAttributes: attrs,
	}, swapAliasName)
	if errors.Is(err, ErrAKProfileRefused) {
		if issued != nil {
			t.Fatalf("issued = %v, want nil", issued)
		}
		if n := counting.generated.Load(); n != 0 {
			t.Fatalf("a refused AK request generated %d key(s) before refusing", n)
		}
		if _, keyErr := c.keyStore.Signer(context.Background(), attrs); keyErr == nil {
			t.Fatal("a refused AK request left a generated key in the keystore")
		}
		return
	}
	if err != nil {
		t.Fatalf("IssueCertificateWithProfile: %v", err)
	}
	if reg.calls != 1 {
		t.Fatalf("profile looked up %d times, want once", reg.calls)
	}
	if n := counting.generated.Load(); n != 1 {
		t.Fatalf("issuance generated %d key(s), want 1: the count must see generation", n)
	}
	assertNotAKUsages(t, issued.Certificate, server)
}

// assertNotAKUsages fails unless cert carries want's key usages and none of
// the AK profile's: the AK profile shares ClientAuth and ServerAuth with the
// TLS profiles, so only its AIK certificate purpose, its key usage and its
// extended key usage set as a whole tell the two apart.
func assertNotAKUsages(t *testing.T, cert *x509.Certificate, want ProfileProvider) {
	t.Helper()
	ak := NewTCGAttestationKeyProfile()
	for _, oid := range cert.UnknownExtKeyUsage {
		for _, akOID := range tcgAIKCertificateExtKeyUsage() {
			if oid.Equal(akOID) {
				t.Fatalf("certificate carries the AK profile's extended key usage %v", oid)
			}
		}
	}
	if cert.KeyUsage == ak.KeyUsage() && want.KeyUsage() != ak.KeyUsage() {
		t.Fatalf("certificate key usage %v is the AK profile's, want %v of profile %s",
			cert.KeyUsage, want.KeyUsage(), want.Name())
	}
	if !slices.Equal(cert.ExtKeyUsage, want.ExtKeyUsage()) {
		t.Fatalf("certificate extended key usage %v, want %v of profile %s",
			cert.ExtKeyUsage, want.ExtKeyUsage(), want.Name())
	}
}

// A registry lookup that fails refuses the request before any key is
// generated, rather than letting issuance go on unchecked.
func TestIssueCertificateWithProfile_ProfileLookupErrorLeavesNoKey(t *testing.T) {
	c := setupTestCA(t)
	lookupErr := errors.New("registry unavailable")
	c.profiles = &swapRegistry{ProfileRegistry: c.Profiles(), err: lookupErr}
	counting := countKeyGenerations(c)

	attrs := swapKeyAttrs("ak-alias-lookup-error")
	issued, err := c.IssueCertificateWithProfile(context.Background(), &CertificateRequest{
		TenantID:      testTenant,
		Subject:       Subject{CommonName: attrs.CN},
		Valid:         365,
		KeyAttributes: attrs,
	}, swapAliasName)
	if !errors.Is(err, lookupErr) {
		t.Fatalf("err = %v, want %v", err, lookupErr)
	}
	if issued != nil {
		t.Fatalf("issued = %v, want nil", issued)
	}
	if n := counting.generated.Load(); n != 0 {
		t.Fatalf("a failed profile lookup generated %d key(s) before refusing", n)
	}
	if _, keyErr := c.keyStore.Signer(context.Background(), attrs); keyErr == nil {
		t.Fatal("a failed profile lookup left a generated key in the keystore")
	}
}
