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
	"testing"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"
)

// fakeAKCredentialMaker stands in for TPM2_MakeCredential: it records the
// secret the CA bound so a test can play the device that activated it.
type fakeAKCredentialMaker struct {
	secret []byte
	area   []byte
	err    error
}

func (f *fakeAKCredentialMaker) MakeCredentialWithExternalEK(_ *x509.Certificate, area, secret []byte) ([]byte, []byte, []byte, error) {
	if f.err != nil {
		return nil, nil, nil, f.err
	}
	f.secret = append([]byte(nil), secret...)
	f.area = append([]byte(nil), area...)
	return []byte("credential-blob"), []byte("encrypted-secret"), f.secret, nil
}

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
	maker   *fakeAKCredentialMaker
	request *CertificateRequest
	akKey   *ecdsa.PrivateKey
	area    []byte
	ekDER   []byte
}

func newAKActivationFixture(t *testing.T) *akActivationFixture {
	t.Helper()
	ca := createTestCAForTCG(t)
	root, rootKey := newTestEKRoot(t, "Test TPM Manufacturer Root")
	ek := newTestEKLeaf(t, "Test EK", root, rootKey, ekLeafOptions{extKeyUsageAny: true})
	ca.config = &MultiIdentityCAConfig{TCGConfig: trustAnchorsFile(t, root)}
	maker := &fakeAKCredentialMaker{}
	ca.akCredMaker = maker

	signerKey := generateTestECDSAKey(t)
	issuerCert := createSelfSignedCACert(t, signerKey)
	request := createTestCertRequest(t, signerKey, issuerCert)
	request.Subject.CommonName = "Device AK"
	akKey := generateTestECDSAKey(t)

	return &akActivationFixture{
		ca:      ca,
		maker:   maker,
		request: request,
		akKey:   akKey,
		area:    akPublicArea(t, akKey, akAttrs{}),
		ekDER:   ek.Raw,
	}
}

func (f *akActivationFixture) assertNothingStored(t *testing.T) {
	t.Helper()
	if _, err := f.ca.certStore.GetCertificate("Device AK"); err == nil {
		t.Fatal("an AK certificate was stored without a verified activation")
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
	if string(f.maker.area) != string(f.area) {
		t.Fatal("MakeCredential was not bound to the AK public area")
	}
	f.assertNothingStored(t)

	cert, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, f.maker.secret)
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
	wrong := append([]byte(nil), f.maker.secret...)
	wrong[0] ^= 0xff
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, wrong); !errors.Is(err, ErrTCGAKActivationFailed) {
		t.Fatalf("wrong secret: error = %v, want ErrTCGAKActivationFailed", err)
	}
	// The record is gone: even the right secret no longer works.
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, f.maker.secret); !errors.Is(err, ErrTCGAKChallengeUnknown) {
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
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, f.maker.secret); err != nil {
		t.Fatalf("first activation error = %v", err)
	}
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, f.maker.secret); !errors.Is(err, ErrTCGAKChallengeUnknown) {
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
	now = now.Add(AKChallengeTTL)
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, f.maker.secret); !errors.Is(err, ErrTCGAKChallengeExpired) {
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
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, "tenant-b", f.maker.secret); !errors.Is(err, ErrTCGAKChallengeUnknown) {
		t.Fatalf("other tenant: error = %v, want ErrTCGAKChallengeUnknown", err)
	}
	// A foreign tenant that knows the ID cannot consume the owner's
	// challenge: the owner still activates with the right secret.
	if _, err := f.ca.ActivateAKCertificate(ctx, ch.ID, "tenant-a", f.maker.secret); err != nil {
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

	cert, err := f.ca.ActivateAKCertificate(ctx, ch.ID, f.request.TenantID, f.maker.secret)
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
			if f.maker.secret != nil {
				t.Fatal("MakeCredential ran for a refused area")
			}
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
	if f.maker.secret != nil {
		t.Fatal("MakeCredential ran for an untrusted EK")
	}
}

func TestAKChallenge_MissingEKRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	if _, err := f.ca.ChallengeAKCertificate(context.Background(), f.request, f.area, nil); !errors.Is(err, ErrTCGMissingEKCert) {
		t.Fatalf("error = %v, want ErrTCGMissingEKCert", err)
	}
}

func TestAKChallenge_NoTPMRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	f.ca.akCredMaker = nil
	if f.ca.getTPM() != nil {
		t.Skip("a package TPM is configured")
	}
	if _, err := f.ca.ChallengeAKCertificate(context.Background(), f.request, f.area, f.ekDER); !errors.Is(err, ErrTPMNotConfigured) {
		t.Fatalf("error = %v, want ErrTPMNotConfigured", err)
	}
}

func TestAKChallenge_MakeCredentialFailureRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	f.maker.err = errors.New("tpm failure")
	if _, err := f.ca.ChallengeAKCertificate(context.Background(), f.request, f.area, f.ekDER); !errors.Is(err, ErrTCGMakeCredentialFailed) {
		t.Fatalf("error = %v, want ErrTCGMakeCredentialFailed", err)
	}
}

func TestIssueAKCertificate_ReturnsResidencySentinel(t *testing.T) {
	ca := createTestCAForTCG(t)
	_, err := ca.IssueAKCertificate(context.Background(), &CertificateRequest{}, generateTestECDSAKey(t).Public())
	if !errors.Is(err, ErrTCGAKResidencyUnverified) {
		t.Fatalf("error = %v, want ErrTCGAKResidencyUnverified", err)
	}
}

// issueAKRawViaActivation runs both Raw steps against ca with a fake TPM and
// a fresh trusted EK, returning the certificate DER.
func issueAKRawViaActivation(t *testing.T, ca *CA, commonName, tenantID string) []byte {
	t.Helper()
	root, rootKey := newTestEKRoot(t, "Test TPM Manufacturer Root")
	ek := newTestEKLeaf(t, "Test EK", root, rootKey, ekLeafOptions{extKeyUsageAny: true})
	if ca.config == nil {
		ca.config = &MultiIdentityCAConfig{}
	}
	ca.config.TCGConfig = trustAnchorsFile(t, root)
	maker := &fakeAKCredentialMaker{}
	ca.akCredMaker = maker
	area := akPublicArea(t, generateTestECDSAKey(t), akAttrs{})

	id, blob, encSecret, err := ca.ChallengeAKCertificateRaw(context.Background(), commonName, "Test Org", area, ek.Raw, tenantID)
	if err != nil {
		t.Fatalf("ChallengeAKCertificateRaw() error = %v", err)
	}
	if id == "" || len(blob) == 0 || len(encSecret) == 0 {
		t.Fatal("ChallengeAKCertificateRaw() returned an incomplete challenge")
	}
	der, err := ca.ActivateAKCertificateRaw(context.Background(), id, maker.secret, tenantID)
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
