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

package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

type akAttrs struct {
	unrestricted  bool
	noFixedTPM    bool
	noFixedParent bool
	decrypt       bool
	noSignEncrypt bool
}

// akPublicArea marshals a TPMT_PUBLIC for an ECC P-256 key with the given
// attribute deviations from a well-formed AK.
func akPublicArea(t *testing.T, key *ecdsa.PrivateKey, a akAttrs) []byte {
	t.Helper()
	pub := gotpm.TPMTPublic{
		Type:    gotpm.TPMAlgECC,
		NameAlg: gotpm.TPMAlgSHA256,
		ObjectAttributes: gotpm.TPMAObject{
			FixedTPM:            !a.noFixedTPM,
			FixedParent:         !a.noFixedParent,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			Restricted:          !a.unrestricted,
			SignEncrypt:         !a.noSignEncrypt,
			Decrypt:             a.decrypt,
		},
		Parameters: gotpm.NewTPMUPublicParms(gotpm.TPMAlgECC, &gotpm.TPMSECCParms{
			Scheme: gotpm.TPMTECCScheme{
				Scheme: gotpm.TPMAlgECDSA,
				Details: gotpm.NewTPMUAsymScheme(gotpm.TPMAlgECDSA, &gotpm.TPMSSigSchemeECDSA{
					HashAlg: gotpm.TPMAlgSHA256,
				}),
			},
			CurveID: gotpm.TPMECCNistP256,
		}),
		Unique: gotpm.NewTPMUPublicID(gotpm.TPMAlgECC, &gotpm.TPMSECCPoint{
			X: gotpm.TPM2BECCParameter{Buffer: key.X.FillBytes(make([]byte, 32))},
			Y: gotpm.TPM2BECCParameter{Buffer: key.Y.FillBytes(make([]byte, 32))},
		}),
	}
	return gotpm.Marshal(pub)
}

type akActivationFixture struct {
	ca      *CA
	device  *softwareEKDevice
	request *CertificateRequest
	akKey   *ecdsa.PrivateKey
	area    []byte
	ekDER   []byte
}

// newAKActivationFixture composes a CA the way the daemon does -- no TPM,
// its replicated store present -- and a software device whose EK chains to
// a trusted manufacturer root.
func newAKActivationFixture(t *testing.T) *akActivationFixture {
	t.Helper()
	ca := setupTestCA(t)
	device := newSoftwareEKDevice(t)
	device.trust(t, ca)
	return &akActivationFixture{
		ca:      ca,
		device:  device,
		request: akRequest(testTenant),
		akKey:   device.akKey.(*ecdsa.PrivateKey),
		area:    device.area,
		ekDER:   device.ekCert.Raw,
	}
}

// answer is the secret the device's TPM recovers from ch.
func (f *akActivationFixture) answer(t *testing.T, ch *AKChallenge) []byte {
	t.Helper()
	secret, err := f.device.activate(t, ch)
	if err != nil {
		t.Fatalf("device activation error = %v", err)
	}
	return secret
}

func (f *akActivationFixture) assertNothingStored(t *testing.T) {
	t.Helper()
	if _, err := f.ca.certStore.GetCertificate("Device AK"); err == nil {
		t.Fatal("an AK certificate was stored without a verified activation")
	}
}

// assertNoPendingChallenge fails if a refused challenge left a record.
func (f *akActivationFixture) assertNoPendingChallenge(t *testing.T) {
	t.Helper()
	keys, err := f.ca.revocationStore.List(context.Background(), akChallengeKeyPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Fatalf("a refused challenge left %d pending record(s)", len(keys))
	}
}

func TestAKActivation_CorrectSecretIssuesWithResidencyOIDs(t *testing.T) {
	f := newAKActivationFixture(t)
	ctx := context.Background()

	ch, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() error = %v", err)
	}
	if ch.ID == "" || len(ch.CredentialBlob) == 0 || len(ch.EncryptedSecret) == 0 {
		t.Fatalf("ChallengeAKCertificate() returned an incomplete challenge: %+v", ch)
	}
	f.assertNothingStored(t)

	// The device's integrity check over the AK Name passes only for a
	// challenge bound to this AK.
	cert, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, f.answer(t, ch))
	if err != nil {
		t.Fatalf("ActivateAKCertificate() error = %v", err)
	}
	if !cert.PublicKey.(*ecdsa.PublicKey).Equal(f.akKey.Public()) {
		t.Fatal("certificate does not carry the AK public key from the area")
	}
	var residency, restricted bool
	for _, p := range cert.Policies {
		if p.Equal(TCGVerifiedTPMResidencyPolicy) {
			residency = true
		}
		if p.Equal(TCGVerifiedTPMRestrictedPolicy) {
			restricted = true
		}
	}
	if !residency || !restricted {
		t.Fatalf("certificate lacks residency OIDs: residency=%v restricted=%v", residency, restricted)
	}
	if _, err := f.ca.certStore.GetCertificate("Device AK"); err != nil {
		t.Fatalf("issued AK certificate was not stored: %v", err)
	}
}

func TestAKActivation_WrongSecretRefusedAndConsumed(t *testing.T) {
	f := newAKActivationFixture(t)
	ctx := context.Background()
	ch, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() error = %v", err)
	}
	secret := f.answer(t, ch)
	wrong := append([]byte(nil), secret...)
	wrong[0] ^= 0xff
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, wrong); !errors.Is(err, ErrTCGAKActivationFailed) {
		t.Fatalf("wrong secret: error = %v, want ErrTCGAKActivationFailed", err)
	}
	// The record is gone: even the right secret no longer works.
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, secret); !errors.Is(err, ErrTCGAKChallengeUnknown) {
		t.Fatalf("after wrong secret: error = %v, want ErrTCGAKChallengeUnknown", err)
	}
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, nil); !errors.Is(err, ErrTCGAKChallengeUnknown) {
		t.Fatalf("empty secret on consumed id: error = %v", err)
	}
	f.assertNothingStored(t)
}

func TestAKActivation_EmptySecretRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	ctx := context.Background()
	ch, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() error = %v", err)
	}
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, nil); !errors.Is(err, ErrTCGAKActivationFailed) {
		t.Fatalf("empty secret: error = %v, want ErrTCGAKActivationFailed", err)
	}
	f.assertNothingStored(t)
}

func TestAKActivation_ReplayRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	ctx := context.Background()
	ch, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() error = %v", err)
	}
	secret := f.answer(t, ch)
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, secret); err != nil {
		t.Fatalf("first activation error = %v", err)
	}
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, secret); !errors.Is(err, ErrTCGAKChallengeUnknown) {
		t.Fatalf("replay: error = %v, want ErrTCGAKChallengeUnknown", err)
	}
}

func TestAKActivation_UnknownIDRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	if _, err := f.ca.ActivateAKCertificate(context.Background(), "no-such-id", "", []byte("x")); !errors.Is(err, ErrTCGAKChallengeUnknown) {
		t.Fatalf("unknown id: error = %v, want ErrTCGAKChallengeUnknown", err)
	}
}

func TestAKActivation_ExpiredRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	ctx := context.Background()
	now := time.Now()
	f.ca.clock = func() time.Time { return now }
	ch, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() error = %v", err)
	}
	secret := f.answer(t, ch)
	now = now.Add(AKChallengeTTL)
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, secret); !errors.Is(err, ErrTCGAKChallengeExpired) {
		t.Fatalf("expired: error = %v, want ErrTCGAKChallengeExpired", err)
	}
	f.assertNothingStored(t)
}

func TestAKActivation_OtherTenantRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	ctx := context.Background()
	f.request.TenantID = "tenant-a"
	ch, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() error = %v", err)
	}
	secret := f.answer(t, ch)
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, "tenant-b", secret); !errors.Is(err, ErrTCGAKChallengeUnknown) {
		t.Fatalf("other tenant: error = %v, want ErrTCGAKChallengeUnknown", err)
	}
	// A foreign tenant that knows the ID cannot consume the owner's
	// challenge: the owner still activates with the right secret.
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, "tenant-a", secret); err != nil {
		t.Fatalf("owner after other tenant: error = %v, want the certificate", err)
	}
}

// TestAKActivation_RequestMutationAfterChallengeIgnored proves the pending
// challenge holds its own copy of the certificate inputs: changing the
// caller's request, its SANs or their slices after ChallengeAKCertificate
// returns does not change the names ActivateAKCertificate signs.
func TestAKActivation_RequestMutationAfterChallengeIgnored(t *testing.T) {
	f := newAKActivationFixture(t)
	ctx := context.Background()
	f.request.SANS = &SubjectAlternativeNames{
		DNS:   []string{"device.example.com"},
		Email: []string{"device@example.com"},
	}
	ch, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() error = %v", err)
	}

	f.request.SANS.DNS[0] = "attacker.example.com"
	f.request.SANS.Email = append(f.request.SANS.Email, "attacker@example.com")
	f.request.Subject.CommonName = "Attacker AK"

	cert, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, f.answer(t, ch))
	if err != nil {
		t.Fatalf("ActivateAKCertificate() error = %v", err)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "device.example.com" {
		t.Fatalf("DNSNames = %v, want [device.example.com]", cert.DNSNames)
	}
	if len(cert.EmailAddresses) != 1 || cert.EmailAddresses[0] != "device@example.com" {
		t.Fatalf("EmailAddresses = %v, want [device@example.com]", cert.EmailAddresses)
	}
	if cert.Subject.CommonName != "Device AK" {
		t.Fatalf("CommonName = %q, want Device AK", cert.Subject.CommonName)
	}
}

func TestAKChallenge_BadPublicAreaRefused(t *testing.T) {
	cases := map[string]akAttrs{
		"unrestricted":   {unrestricted: true},
		"no fixedTPM":    {noFixedTPM: true},
		"no fixedParent": {noFixedParent: true},
		"decrypt":        {decrypt: true},
		"not signing":    {noSignEncrypt: true},
	}
	for name, attrs := range cases {
		t.Run(name, func(t *testing.T) {
			f := newAKActivationFixture(t)
			area := akPublicArea(t, f.akKey, attrs)
			_, err := f.ca.ChallengeAKCertificate(context.Background(), f.request, area, f.ekDER)
			if !errors.Is(err, ErrTCGAKInvalidPublicArea) {
				t.Fatalf("error = %v, want ErrTCGAKInvalidPublicArea", err)
			}
			f.assertNoPendingChallenge(t)
		})
	}
	t.Run("software key bytes", func(t *testing.T) {
		f := newAKActivationFixture(t)
		der, err := x509.MarshalPKIXPublicKey(f.akKey.Public())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.ca.ChallengeAKCertificate(context.Background(), f.request, der, f.ekDER); !errors.Is(err, ErrTCGAKInvalidPublicArea) {
			t.Fatalf("error = %v, want ErrTCGAKInvalidPublicArea", err)
		}
	})
}

func TestAKChallenge_UntrustedEKRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	otherRoot, otherKey := newTestEKRoot(t, "Unknown Root")
	rogue := newTestEKLeaf(t, "Rogue EK", otherRoot, otherKey, ekLeafOptions{extKeyUsageAny: true})
	_, err := f.ca.ChallengeAKCertificate(context.Background(), f.request, f.area, rogue.Raw)
	if !errors.Is(err, ErrTCGEKCertUntrusted) {
		t.Fatalf("error = %v, want ErrTCGEKCertUntrusted", err)
	}
	f.assertNoPendingChallenge(t)
}

// TestAKChallenge_GeneralPurposeLeafUnderTrustedRootRefused proves a chain to
// a trusted manufacturer root is not on its own proof that the key is an
// endorsement key: a leaf carrying only anyExtendedKeyUsage, the usage a
// general-purpose credential carries, gets no challenge.
func TestAKChallenge_GeneralPurposeLeafUnderTrustedRootRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	general := newTestEKLeaf(t, "General Purpose Key", f.device.root, f.device.rootKey, ekLeafOptions{extKeyUsageAny: true})
	_, err := f.ca.ChallengeAKCertificate(context.Background(), f.request, f.area, general.Raw)
	if !errors.Is(err, ErrTCGEKCertUntrusted) {
		t.Fatalf("error = %v, want ErrTCGEKCertUntrusted", err)
	}
	f.assertNoPendingChallenge(t)
}

func TestAKChallenge_MissingEKRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	if _, err := f.ca.ChallengeAKCertificate(context.Background(), f.request, f.area, nil); !errors.Is(err, ErrTCGMissingEKCert) {
		t.Fatalf("error = %v, want ErrTCGMissingEKCert", err)
	}
}

// TestAKChallenge_ExternalSignerRefused: a challenge is redeemed on any
// replica, so it must be signed by the CA's own key; a request naming
// another signer is refused before any record is written.
func TestAKChallenge_ExternalSignerRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	signerKey := generateTestECDSAKey(t)
	f.request.Signer = signerKey
	f.request.IssuerCert = createSelfSignedCACert(t, signerKey)
	if _, err := f.ca.ChallengeAKCertificate(context.Background(), f.request, f.area, f.ekDER); !errors.Is(err, ErrTCGInvalidIssuer) {
		t.Fatalf("error = %v, want ErrTCGInvalidIssuer", err)
	}
	f.assertNoPendingChallenge(t)
}

// storeWithoutGuardedDelete hides the guarded delete of the store it wraps.
type storeWithoutGuardedDelete struct {
	storage.Backend
}

// TestAKChallenge_StoreWithoutGuardedDeleteRefused: without a guarded
// delete two replicas could both redeem one challenge, so the CA refuses
// rather than fall back to read-then-delete.
func TestAKChallenge_StoreWithoutGuardedDeleteRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	f.ca.revocationStore = storeWithoutGuardedDelete{f.ca.revocationStore}
	if _, err := f.ca.ChallengeAKCertificate(context.Background(), f.request, f.area, f.ekDER); !errors.Is(err, ErrStorageError) {
		t.Fatalf("challenge: error = %v, want ErrStorageError", err)
	}
	if _, err := f.ca.ActivateAKCertificate(context.Background(), strings.Repeat("ab", akChallengeIDBytes), f.request.TenantID, []byte("x")); !errors.Is(err, ErrStorageError) {
		t.Fatalf("activate: error = %v, want ErrStorageError", err)
	}
}

// TestAKChallenge_LimitRefused: at maxPendingAKChallenges live records a
// new challenge is refused; once they have expired it is accepted again.
func TestAKChallenge_LimitRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	ctx := context.Background()
	now := time.Now()
	f.ca.clock = func() time.Time { return now }
	f.ca.akChallengeLimit = 3
	issuer, err := f.ca.akIssuerID()
	if err != nil {
		t.Fatal(err)
	}
	pending := func() int {
		t.Helper()
		keys, err := f.ca.revocationStore.List(ctx, akChallengePrefix(issuer))
		if err != nil {
			t.Fatal(err)
		}
		return len(keys)
	}

	var first *AKChallenge
	for i := range 3 {
		c, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER)
		if err != nil {
			t.Fatalf("challenge %d: %v", i, err)
		}
		if first == nil {
			first = c
		}
	}
	if _, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER); !errors.Is(err, ErrTCGAKChallengeLimit) {
		t.Fatalf("at the limit: error = %v, want ErrTCGAKChallengeLimit", err)
	}

	// A redeemed challenge gives its slot back.
	if _, err := f.ca.ActivateAKCertificate(ctx, first.ID, f.request.TenantID, f.answer(t, first)); err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if _, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER); err != nil {
		t.Fatalf("after a redemption: error = %v, want a challenge", err)
	}
	if _, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER); !errors.Is(err, ErrTCGAKChallengeLimit) {
		t.Fatalf("full again: error = %v, want ErrTCGAKChallengeLimit", err)
	}

	// Lapsed challenges give their slots back, records and all.
	now = now.Add(AKChallengeTTL)
	if _, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER); err != nil {
		t.Fatalf("after expiry: error = %v, want a challenge", err)
	}
	if got := pending(); got != 1 {
		t.Fatalf("pending after expiry = %d, want 1", got)
	}
}

// listBarrierStore holds every caller that lists the store, once armed,
// until n callers have listed (or a short timeout passes), so concurrent
// challenge requests all observe the store before any of them writes: the
// interleaving a count-then-insert capacity check loses.
type listBarrierStore struct {
	storage.Backend
	cad     storage.CompareAndDeleter
	n       int
	armed   atomic.Bool
	mu      sync.Mutex
	arrived int
	all     chan struct{}
}

func newListBarrierStore(backend storage.Backend, n int) *listBarrierStore {
	return &listBarrierStore{
		Backend: backend,
		cad:     backend.(storage.CompareAndDeleter),
		n:       n,
		all:     make(chan struct{}),
	}
}

func (s *listBarrierStore) List(ctx context.Context, prefix string) ([]string, error) {
	keys, err := s.Backend.List(ctx, prefix)
	if s.armed.Load() {
		s.mu.Lock()
		s.arrived++
		if s.arrived == s.n {
			close(s.all)
		}
		s.mu.Unlock()
		select {
		case <-s.all:
		case <-time.After(2 * time.Second):
		}
	}
	return keys, err
}

func (s *listBarrierStore) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return s.cad.CompareAndDelete(ctx, key, expected)
}

// TestAKChallenge_LimitHoldsUnderConcurrentRequests proves the pending
// challenge limit is reserved atomically: with one slot left, simultaneous
// requests that all see the free slot before any writes still produce
// exactly one challenge, and the store never holds more than the limit.
func TestAKChallenge_LimitHoldsUnderConcurrentRequests(t *testing.T) {
	f := newAKActivationFixture(t)
	ctx := context.Background()
	const racers = 8
	const limit = 4
	f.ca.akChallengeLimit = limit
	barrier := newListBarrierStore(f.ca.revocationStore, racers)
	f.ca.revocationStore = barrier

	for i := range limit - 1 {
		if _, err := f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER); err != nil {
			t.Fatalf("fill challenge %d: %v", i, err)
		}
	}

	barrier.armed.Store(true)
	var wg sync.WaitGroup
	errs := make([]error, racers)
	for i := range racers {
		wg.Go(func() {
			_, errs[i] = f.ca.ChallengeAKCertificate(ctx, f.request, f.area, f.ekDER)
		})
	}
	wg.Wait()
	barrier.armed.Store(false)

	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, ErrTCGAKChallengeLimit):
			t.Fatalf("racer error = %v, want nil or ErrTCGAKChallengeLimit", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d racers got the last slot, want exactly 1", won)
	}
	issuer, err := f.ca.akIssuerID()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := f.ca.revocationStore.List(ctx, akChallengePrefix(issuer))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != limit {
		t.Fatalf("store holds %d pending challenges, want the limit %d", len(keys), limit)
	}
}

func TestIssueAKCertificate_ReturnsResidencySentinel(t *testing.T) {
	ca := createTestCAForTCG(t)
	_, err := ca.IssueAKCertificate(context.Background(), &CertificateRequest{}, generateTestECDSAKey(t).Public())
	if !errors.Is(err, ErrTCGAKResidencyUnverified) {
		t.Fatalf("error = %v, want ErrTCGAKResidencyUnverified", err)
	}
}

// issueAKRawViaActivation runs both Raw steps against ca with a software
// device whose EK chains to a root ca trusts, returning the certificate DER.
func issueAKRawViaActivation(t *testing.T, ca *CA, commonName, tenantID string) []byte {
	t.Helper()
	device := newSoftwareEKDevice(t)
	device.trust(t, ca)

	id, blob, encSecret, err := ca.ChallengeAKCertificateRaw(context.Background(), commonName, "Test Org", device.area, device.ekCert.Raw, tenantID)
	if err != nil {
		t.Fatalf("ChallengeAKCertificateRaw() error = %v", err)
	}
	if id == "" || len(blob) == 0 || len(encSecret) == 0 {
		t.Fatal("ChallengeAKCertificateRaw() returned an incomplete challenge")
	}
	secret, err := device.activate(t, &AKChallenge{ID: id, CredentialBlob: blob, EncryptedSecret: encSecret})
	if err != nil {
		t.Fatalf("device activation error = %v", err)
	}
	der, err := ca.ActivateAKCertificateRaw(context.Background(), id, secret, tenantID)
	if err != nil {
		t.Fatalf("ActivateAKCertificateRaw() error = %v", err)
	}
	return der
}

func TestAKActivationRaw_RoundTrip(t *testing.T) {
	ca := setupTestCA(t)
	der := issueAKRawViaActivation(t, ca, "ak-raw-ok", testTenant)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate() error = %v", err)
	}
	if cert.Subject.CommonName != "ak-raw-ok" {
		t.Fatalf("CommonName = %q", cert.Subject.CommonName)
	}
}

func TestAKActivationRaw_SoftwareKeyRefused(t *testing.T) {
	ca := setupTestCA(t)
	der, err := x509.MarshalPKIXPublicKey(generateTestECDSAKey(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ca.ChallengeAKCertificateRaw(context.Background(), "ak", "Test Org", der, []byte("ek"), testTenant); !errors.Is(err, ErrTCGAKInvalidPublicArea) {
		t.Fatalf("error = %v, want ErrTCGAKInvalidPublicArea", err)
	}
	if _, err := ca.ActivateAKCertificateRaw(context.Background(), "unknown", []byte("secret"), testTenant); !errors.Is(err, ErrTCGAKChallengeUnknown) {
		t.Fatalf("error = %v, want ErrTCGAKChallengeUnknown", err)
	}
}
