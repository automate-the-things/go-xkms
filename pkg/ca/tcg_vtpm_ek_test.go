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
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

const vtpmTestTenant = "tenant-a"

// fakeHostResults holds one result per host EK digest, or fails.
type fakeHostResults struct {
	mu      sync.Mutex
	results map[[sha256.Size]byte]*results.Result
	err     error

	// onLookup runs at each lookup, before the result is read; a test
	// uses it to make the lookup slow.
	onLookup func()
}

func (f *fakeHostResults) HostResult(_ context.Context, _ string, digest [sha256.Size]byte) (*results.Result, error) {
	if f.onLookup != nil {
		f.onLookup()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	// The tenant is not filtered here, so the issuer's own tenant check is
	// what a test of another tenant's result exercises.
	r := f.results[digest]
	if r == nil {
		return nil, nil
	}
	cp := *r
	return &cp, nil
}

func (f *fakeHostResults) set(digest [sha256.Size]byte, r *results.Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results[digest] = r
}

// affirmingHostResult is a boot-layer result of tenant appraised at at.
func affirmingHostResult(tenant string, at time.Time) *results.Result {
	return &results.Result{
		ID:          "r1",
		Tenant:      tenant,
		IssuedAt:    at.Unix(),
		ExpiresAt:   at.Add(time.Hour).Unix(),
		AppraisedAt: at,
		Layer:       results.LayerBoot,
		Class:       results.ClassTPM2,
		Status:      results.TierAffirming,
		TrustVector: results.TrustVector{Hardware: results.ValueAffirming, Executables: results.ValueAffirming},
	}
}

type vtpmFixture struct {
	ca         *CA
	issuer     *VTPMEKIssuer
	results    *fakeHostResults
	now        time.Time
	interKey   crypto.Signer
	interCert  *x509.Certificate
	hostDigest [sha256.Size]byte
	req        *VTPMEKRequest

	// ekKey is the vTPM's EK private key and akName the name of its
	// activation key: together they answer the residency challenge.
	ekKey  crypto.Signer
	akName []byte

	// hostKey is the host TPM's EK private key and hostAKName the name of
	// its activation key: together they prove the request is the host's.
	hostKey    *ecdsa.PrivateKey
	hostAKName []byte
}

func newVTPMFixture(t *testing.T, ek crypto.Signer) *vtpmFixture {
	t.Helper()
	ca, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
	f := &vtpmFixture{
		ca:      ca,
		results: &fakeHostResults{results: map[[sha256.Size]byte]*results.Result{}},
		now:     time.Now(),
	}
	// The issuer signs with the CA's own endorsement intermediate.
	var err error
	f.interKey, f.interCert, _, err = ca.resolveEndorsementSigner(context.Background())
	if err != nil {
		t.Fatalf("resolveEndorsementSigner: %v", err)
	}

	hostEK, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate host EK: %v", err)
	}
	f.hostDigest, err = evidence.HostEKDigest(&hostEK.PublicKey)
	if err != nil {
		t.Fatalf("host digest: %v", err)
	}
	f.results.set(f.hostDigest, affirmingHostResult(vtpmTestTenant, f.now.Add(-time.Second)))
	f.hostKey = hostEK
	// The request holds a copy of the host EK public key, so a test that
	// changes it leaves the key that answers the host challenge intact.
	hostPub := hostEK.PublicKey

	f.req = &VTPMEKRequest{
		TenantID:                vtpmTestTenant,
		VMID:                    "vm-17",
		HostEKPublic:            &hostPub,
		HostActivationKeyPublic: gotpm.Marshal(gotpm.RSASRKTemplate),
		EKPublic:                ek.Public(),
		ActivationKeyPublic:     gotpm.Marshal(gotpm.ECCSRKTemplate),
		TPMManufacturer:         "id:00001014",
		TPMModel:                "swtpm",
		TPMVersion:              "id:20191023",
		TPMSpecLevel:            0,
		TPMSpecRevision:         164,
	}

	f.issuer, err = f.ca.NewVTPMEKIssuer(VTPMEKIssuerConfig{
		HostResults:  f.results,
		MaxResultAge: time.Minute,
		Now:          func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatalf("NewVTPMEKIssuer: %v", err)
	}
	f.ekKey = ek
	f.akName, err = tpm2.ActivationKeyName(f.req.ActivationKeyPublic)
	if err != nil {
		t.Fatalf("ActivationKeyName: %v", err)
	}
	f.hostAKName, err = tpm2.ActivationKeyName(f.req.HostActivationKeyPublic)
	if err != nil {
		t.Fatalf("host ActivationKeyName: %v", err)
	}
	return f
}

// activateHost answers the host's challenge as the host TPM would, with
// the host EK private key and the host activation key's name.
func (f *vtpmFixture) activateHost(t *testing.T, ch *VTPMEKChallenge) []byte {
	t.Helper()
	return softwareActivateCredential(t, f.hostKey, f.hostAKName, ch.HostCredentialBlob, ch.HostEncryptedSecret)
}

// activate answers ch as the vTPM would with TPM2_ActivateCredential: it
// recovers the secret from the challenge blobs alone, with the EK private
// key and the activation key's name.
func (f *vtpmFixture) activate(t *testing.T, ch *VTPMEKChallenge) []byte {
	t.Helper()
	return softwareActivateCredential(t, f.ekKey, f.akName, ch.CredentialBlob, ch.EncryptedSecret)
}

func generateVTPMRSAEK(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA EK: %v", err)
	}
	return k
}

// softwareActivateCredential is TPM2_ActivateCredential (TPM 2.0 Part 1
// §24) done in software for an EK with nameAlg SHA-256 and AES-128-CFB:
// it recovers the seed with the EK private key, checks the integrity HMAC
// over the encrypted credential and name, and decrypts the credential.
func softwareActivateCredential(t *testing.T, ek crypto.Signer, name, idObject, encSecret []byte) []byte {
	t.Helper()
	var seed []byte
	switch k := ek.(type) {
	case *rsa.PrivateKey:
		var err error
		seed, err = rsa.DecryptOAEP(sha256.New(), nil, k, encSecret, []byte("IDENTITY\x00"))
		if err != nil {
			t.Fatalf("decrypt credential seed: %v", err)
		}
	case *ecdsa.PrivateKey:
		ephX, rest := splitTPM2B(t, encSecret)
		ephY, rest := splitTPM2B(t, rest)
		if len(rest) != 0 {
			t.Fatalf("encrypted secret has %d trailing bytes", len(rest))
		}
		priv, err := k.ECDH()
		if err != nil {
			t.Fatalf("EK as ECDH key: %v", err)
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		point := append([]byte{4}, leftPad(ephX, size)...)
		point = append(point, leftPad(ephY, size)...)
		eph, err := priv.Curve().NewPublicKey(point)
		if err != nil {
			t.Fatalf("ephemeral point: %v", err)
		}
		z, err := priv.ECDH(eph)
		if err != nil {
			t.Fatalf("ECDH: %v", err)
		}
		seed = gotpm.KDFe(crypto.SHA256, z, "IDENTITY", ephX, k.X.FillBytes(make([]byte, size)), 256)
	default:
		t.Fatalf("EK type %T", ek)
	}

	integrity, encIdentity := splitTPM2B(t, idObject)
	mac := hmac.New(sha256.New, gotpm.KDFa(crypto.SHA256, seed, "INTEGRITY", nil, nil, 256))
	mac.Write(encIdentity)
	mac.Write(name)
	if !hmac.Equal(mac.Sum(nil), integrity) {
		t.Fatal("credential integrity check failed")
	}

	block, err := aes.NewCipher(gotpm.KDFa(crypto.SHA256, seed, "STORAGE", name, nil, 128))
	if err != nil {
		t.Fatalf("storage key: %v", err)
	}
	// AES-CFB with a zero IV, decrypted block by block.
	plain := make([]byte, len(encIdentity))
	feedback := make([]byte, aes.BlockSize)
	stream := make([]byte, aes.BlockSize)
	for off := 0; off < len(encIdentity); off += aes.BlockSize {
		block.Encrypt(stream, feedback)
		end := min(off+aes.BlockSize, len(encIdentity))
		subtle.XORBytes(plain[off:end], encIdentity[off:end], stream)
		copy(feedback, encIdentity[off:end])
	}
	secret, rest := splitTPM2B(t, plain)
	if len(rest) != 0 {
		t.Fatalf("credential has %d trailing bytes", len(rest))
	}
	return secret
}

// splitTPM2B splits a size-prefixed TPM2B buffer off the front of b.
func splitTPM2B(t *testing.T, b []byte) (buf, rest []byte) {
	t.Helper()
	if len(b) < 2 || len(b) < 2+int(binary.BigEndian.Uint16(b)) {
		t.Fatalf("truncated TPM2B: %d bytes", len(b))
	}
	n := 2 + int(binary.BigEndian.Uint16(b))
	return b[2:n], b[n:]
}

func leftPad(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	return append(make([]byte, size-len(b)), b...)
}

func TestVTPMEK_IssuedCertificateMatchesEKProfileSection32(t *testing.T) {
	rsaEK := generateVTPMRSAEK(t)
	eccEK := generateTestECDSAKey(t)
	for _, tc := range []struct {
		name     string
		ek       crypto.Signer
		keyUsage x509.KeyUsage
	}{
		{"rsa", rsaEK, x509.KeyUsageKeyEncipherment},
		{"ecc", eccEK, x509.KeyUsageKeyAgreement},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVTPMFixture(t, tc.ek)
			ctx := context.Background()
			ch, err := f.issuer.Begin(ctx, f.req)
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			if len(ch.CredentialBlob) == 0 || len(ch.EncryptedSecret) == 0 || ch.ChallengeID == "" {
				t.Fatalf("challenge incomplete: %+v", ch)
			}
			cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant)
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			checkVTPMEKProfile(t, f, cert, tc.ek.Public(), tc.keyUsage)
		})
	}
}

// checkVTPMEKProfile checks each field TCG EK Credential Profile §3.2 names.
func checkVTPMEKProfile(t *testing.T, f *vtpmFixture, cert *x509.Certificate, ek crypto.PublicKey, keyUsage x509.KeyUsage) {
	t.Helper()
	// Version: v3.
	if cert.Version != 3 {
		t.Errorf("Version = %d, want 3", cert.Version)
	}
	// Serial number: positive, at most 20 octets.
	if cert.SerialNumber.Sign() <= 0 || len(cert.SerialNumber.Bytes()) > 20 {
		t.Errorf("SerialNumber = %v, want positive and at most 20 octets", cert.SerialNumber)
	}
	// Signature algorithm and issuer: the endorsement intermediate's.
	if want := determineSignatureAlgorithm(f.interKey.Public()); cert.SignatureAlgorithm != want {
		t.Errorf("SignatureAlgorithm = %v, want %v", cert.SignatureAlgorithm, want)
	}
	if !bytes.Equal(cert.RawIssuer, f.interCert.RawSubject) {
		t.Errorf("Issuer = %v, want %v", cert.Issuer, f.interCert.Subject)
	}
	if err := cert.CheckSignatureFrom(f.interCert); err != nil {
		t.Errorf("signature does not verify against the endorsement intermediate: %v", err)
	}
	// Validity: from issuance to the no-well-defined-expiration date.
	if cert.NotBefore.After(f.now) || f.now.Sub(cert.NotBefore) > 2*time.Minute {
		t.Errorf("NotBefore = %v, want just before %v", cert.NotBefore, f.now)
	}
	if !cert.NotAfter.Equal(tcgNotAfter) {
		t.Errorf("NotAfter = %v, want %v", cert.NotAfter, tcgNotAfter)
	}
	// Subject: vm:<id>@host:<host EK digest>.
	wantCN := "vm:vm-17@host:" + hex.EncodeToString(f.hostDigest[:])
	if cert.Subject.CommonName != wantCN {
		t.Errorf("Subject CN = %q, want %q", cert.Subject.CommonName, wantCN)
	}
	// Subject OU: the tenant alone (SPEC row authz-tenant-ou).
	if ou := cert.Subject.OrganizationalUnit; len(ou) != 1 || ou[0] != vtpmTestTenant {
		t.Errorf("Subject OU = %q, want [%q]", ou, vtpmTestTenant)
	}
	// Subject public key: the vTPM EK.
	if !ek.(interface{ Equal(crypto.PublicKey) bool }).Equal(cert.PublicKey) {
		t.Error("certified key is not the vTPM EK")
	}
	// Certificate policies: the virtual policy OID.
	if len(cert.Policies) != 1 || !cert.Policies[0].Equal(evidence.OIDVirtualTPMPolicy) {
		t.Errorf("Policies = %v, want [%v]", cert.Policies, evidence.OIDVirtualTPMPolicy)
	}
	// Basic constraints: present, cA false.
	if !cert.BasicConstraintsValid || cert.IsCA {
		t.Errorf("BasicConstraintsValid = %v, IsCA = %v, want true, false", cert.BasicConstraintsValid, cert.IsCA)
	}
	// Authority key identifier: the intermediate's subject key identifier.
	if len(f.interCert.SubjectKeyId) == 0 || !bytes.Equal(cert.AuthorityKeyId, f.interCert.SubjectKeyId) {
		t.Errorf("AuthorityKeyId = %x, want %x", cert.AuthorityKeyId, f.interCert.SubjectKeyId)
	}
	// Key usage: critical, keyEncipherment (RSA) or keyAgreement (ECC).
	if cert.KeyUsage != keyUsage {
		t.Errorf("KeyUsage = %v, want %v", cert.KeyUsage, keyUsage)
	}
	// Extended key usage: tcg-kp-EKCertificate alone.
	if len(cert.ExtKeyUsage) != 0 || len(cert.UnknownExtKeyUsage) != 1 || !cert.UnknownExtKeyUsage[0].Equal(OIDTCGKpEKCertificate) {
		t.Errorf("ExtKeyUsage = %v / %v, want only tcg-kp-EKCertificate", cert.ExtKeyUsage, cert.UnknownExtKeyUsage)
	}

	var sawSAN, sawSDA, sawKU bool
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}):
			sawKU = true
			if !ext.Critical {
				t.Error("key usage extension is not critical")
			}
		case ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}):
			sawSAN = true
			// The subject is not empty, so the SAN is not critical.
			if ext.Critical {
				t.Error("subjectAltName is critical with a non-empty subject")
			}
			checkVTPMEKDirectoryName(t, ext.Value)
		case ext.Id.Equal(oidSubjectDirectoryAttributes):
			sawSDA = true
			checkVTPMEKSpecification(t, ext.Value)
		}
	}
	if !sawKU || !sawSAN || !sawSDA {
		t.Errorf("extensions: keyUsage %v, subjectAltName %v, subjectDirectoryAttributes %v; want all", sawKU, sawSAN, sawSDA)
	}
}

// countingSigner counts the signatures it is asked for.
type countingSigner struct {
	crypto.Signer
	calls int
}

func (c *countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.calls++
	return c.Signer.Sign(r, digest, opts)
}

func TestVTPMEKIssuer_EveryCertificateCarriesVirtualOID(t *testing.T) {
	rsaEK := generateVTPMRSAEK(t)
	for _, tc := range []struct {
		name string
		ek   crypto.Signer
	}{
		{"rsa", rsaEK},
		{"ecc", generateTestECDSAKey(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVTPMFixture(t, tc.ek)
			ctx := context.Background()
			ch, err := f.issuer.Begin(ctx, f.req)
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant)
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			if !evidence.HasVirtualTPMPolicy(cert) {
				t.Fatalf("Policies = %v, want %v", cert.Policies, evidence.OIDVirtualTPMPolicy)
			}
			vmID, digest, err := evidence.ParseVirtualTPMSubject(cert.Subject.CommonName)
			if err != nil {
				t.Fatalf("ParseVirtualTPMSubject(%q): %v", cert.Subject.CommonName, err)
			}
			if vmID != f.req.VMID {
				t.Errorf("VM id = %q, want %q", vmID, f.req.VMID)
			}
			if digest != f.hostDigest {
				t.Errorf("host EK digest = %x, want %x", digest, f.hostDigest)
			}
		})
	}
}

func TestVTPMEKIssuer_RefusesTemplateWithoutVirtualOID(t *testing.T) {
	f := newVTPMFixture(t, generateTestECDSAKey(t))
	signer := &countingSigner{Signer: f.interKey}
	iss := &vtpmEKSigner{signer: signer, cert: f.interCert}
	ctx := context.Background()

	spec, err := f.issuer.spec(ctx, f.req, f.hostDigest, f.now, iss)
	if err != nil {
		t.Fatalf("spec: %v", err)
	}
	profile, ok := spec.Profile.(*baseProfile)
	if !ok {
		t.Fatalf("Profile = %T, want *baseProfile", spec.Profile)
	}
	profile.policies = slices.DeleteFunc(profile.policies, evidence.OIDVirtualTPMPolicy.Equal)

	cert, err := f.issuer.sign(ctx, spec, iss)
	if !errors.Is(err, ErrVTPMEKVirtualPolicyMissing) {
		t.Fatalf("sign error = %v, want ErrVTPMEKVirtualPolicyMissing", err)
	}
	if cert != nil {
		t.Errorf("sign returned a certificate: %v", cert.Subject)
	}
	if signer.calls != 0 {
		t.Errorf("signer called %d times, want 0", signer.calls)
	}
}

// checkVTPMEKDirectoryName checks the SAN directoryName holds the TPM
// manufacturer, model and version.
func checkVTPMEKDirectoryName(t *testing.T, san []byte) {
	t.Helper()
	var names []asn1.RawValue
	if _, err := asn1.Unmarshal(san, &names); err != nil {
		t.Fatalf("parse subjectAltName: %v", err)
	}
	want := map[string]string{
		OIDTCGAttributeTPMManufacturer.String(): "id:00001014",
		OIDTCGAttributeTPMModel.String():        "swtpm",
		OIDTCGAttributeTPMVersion.String():      "id:20191023",
	}
	got := map[string]string{}
	for _, n := range names {
		if n.Class != asn1.ClassContextSpecific || n.Tag != 4 {
			continue
		}
		var rdns []vtpmTestRDNSET
		if _, err := asn1.Unmarshal(n.Bytes, &rdns); err != nil {
			t.Fatalf("parse directoryName: %v", err)
		}
		for _, rdn := range rdns {
			for _, atv := range rdn {
				// EK Credential Profile §3.2 and the TCG attribute
				// definitions type these values UTF8String.
				if atv.Value.Class != asn1.ClassUniversal || atv.Value.Tag != asn1.TagUTF8String {
					t.Errorf("directoryName %s has ASN.1 tag %d, want UTF8String (%d)", atv.Type, atv.Value.Tag, asn1.TagUTF8String)
					continue
				}
				got[atv.Type.String()] = string(atv.Value.Bytes)
			}
		}
	}
	for oid, v := range want {
		if got[oid] != v {
			t.Errorf("directoryName %s = %q, want %q", oid, got[oid], v)
		}
	}
}

// vtpmTestATV keeps an attribute value raw so its ASN.1 tag can be checked.
type vtpmTestATV struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

// vtpmTestRDNSET is a relative distinguished name of raw attribute values.
type vtpmTestRDNSET []vtpmTestATV

// checkVTPMEKSpecification checks subjectDirectoryAttributes holds
// tcg-at-tpmSpecification 2.0, level 0, revision 164.
func checkVTPMEKSpecification(t *testing.T, sda []byte) {
	t.Helper()
	var attrs []struct {
		Type   asn1.ObjectIdentifier
		Values []asn1.RawValue `asn1:"set"`
	}
	if _, err := asn1.Unmarshal(sda, &attrs); err != nil {
		t.Fatalf("parse subjectDirectoryAttributes: %v", err)
	}
	if len(attrs) != 1 || !attrs[0].Type.Equal(OIDTCGAttributeTPMSpecification) || len(attrs[0].Values) != 1 {
		t.Fatalf("subjectDirectoryAttributes = %+v, want one tcg-at-tpmSpecification", attrs)
	}
	var spec TCGTPMSpecification
	if _, err := asn1.Unmarshal(attrs[0].Values[0].FullBytes, &spec); err != nil {
		t.Fatalf("parse tpmSpecification: %v", err)
	}
	if spec != (TCGTPMSpecification{Family: "2.0", Level: 0, Revision: 164}) {
		t.Errorf("tpmSpecification = %+v, want 2.0 level 0 revision 164", spec)
	}
}

func TestVTPMEK_RefusesWithoutFreshAffirmingHostResult(t *testing.T) {
	sourceErr := errors.New("store down")
	for _, tc := range []struct {
		name   string
		mutate func(f *vtpmFixture)
		want   error
	}{
		{"missing", func(f *vtpmFixture) { f.results.set(f.hostDigest, nil) }, ErrVTPMHostResultMissing},
		{"another host's result", func(f *vtpmFixture) {
			r := f.results.results[f.hostDigest]
			f.results.set(f.hostDigest, nil)
			f.results.set([sha256.Size]byte{1}, r)
		}, ErrVTPMHostResultMissing},
		{"another tenant's result", func(f *vtpmFixture) {
			f.results.set(f.hostDigest, affirmingHostResult("tenant-b", f.now))
			f.req.TenantID = vtpmTestTenant
		}, ErrVTPMHostResultMissing},
		{"source fails", func(f *vtpmFixture) { f.results.err = sourceErr }, ErrVTPMHostResultUnavailable},
		{"appraised too long ago", func(f *vtpmFixture) {
			f.results.set(f.hostDigest, affirmingHostResult(vtpmTestTenant, f.now.Add(-2*time.Minute)))
		}, ErrVTPMHostResultStale},
		{"expired", func(f *vtpmFixture) {
			r := affirmingHostResult(vtpmTestTenant, f.now)
			r.ExpiresAt = f.now.Unix()
			f.results.set(f.hostDigest, r)
		}, ErrVTPMHostResultStale},
		{"appraised in the future", func(f *vtpmFixture) {
			f.results.set(f.hostDigest, affirmingHostResult(vtpmTestTenant, f.now.Add(time.Minute)))
		}, ErrVTPMHostResultStale},
		{"no appraisal time", func(f *vtpmFixture) {
			r := affirmingHostResult(vtpmTestTenant, f.now)
			r.AppraisedAt = time.Time{}
			f.results.set(f.hostDigest, r)
		}, ErrVTPMHostResultStale},
		{"contraindicated", func(f *vtpmFixture) {
			r := affirmingHostResult(vtpmTestTenant, f.now)
			r.TrustVector.Executables = results.ValueContraindicated
			r.Status = results.TierContraindicated
			f.results.set(f.hostDigest, r)
		}, ErrVTPMHostResultNotAffirming},
		{"warning", func(f *vtpmFixture) {
			r := affirmingHostResult(vtpmTestTenant, f.now)
			r.TrustVector.Executables = results.ValueWarning
			r.Status = results.TierWarning
			f.results.set(f.hostDigest, r)
		}, ErrVTPMHostResultNotAffirming},
		{"status above its vector", func(f *vtpmFixture) {
			r := affirmingHostResult(vtpmTestTenant, f.now)
			r.TrustVector.Executables = results.ValueContraindicated
			f.results.set(f.hostDigest, r)
		}, ErrVTPMHostResultNotAffirming},
		{"hardware layer only", func(f *vtpmFixture) {
			r := affirmingHostResult(vtpmTestTenant, f.now)
			r.Layer = results.LayerHardware
			f.results.set(f.hostDigest, r)
		}, ErrVTPMHostResultNotAffirming},
		// A boot result affirms for its own stages while the firmware
		// stages leave the shared baseline absent: the host appraisal is
		// not verified, so its boot result authorizes nothing.
		{"boot stages affirm but the appraisal is unverified", func(f *vtpmFixture) {
			r := affirmingHostResult(vtpmTestTenant, f.now)
			r.Basis.Checks = []appraisal.AppraisalCheck{
				{Name: appraisal.AppraisalCheckQuote, Outcome: appraisal.AppraisalPass},
				{Name: appraisal.AppraisalCheckBaseline, Outcome: appraisal.AppraisalAbsent, Reason: "the firmware stages do not affirm"},
			}
			f.results.set(f.hostDigest, r)
		}, ErrVTPMHostResultNotAffirming},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVTPMFixture(t, generateTestECDSAKey(t))
			tc.mutate(f)
			ch, err := f.issuer.Begin(context.Background(), f.req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Begin error = %v, want %v", err, tc.want)
			}
			if ch != nil {
				t.Fatal("Begin returned a challenge with the refusal")
			}
			if tc.want == ErrVTPMHostResultUnavailable && !errors.Is(err, sourceErr) {
				t.Errorf("error %v lost its cause", err)
			}
		})
	}
}

func TestVTPMEK_CompleteRefusesHostResultThatWentStaleOrFailed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(f *vtpmFixture)
		want   error
	}{
		{"stale", func(f *vtpmFixture) { f.now = f.now.Add(2 * time.Minute) }, ErrVTPMHostResultStale},
		{"failed", func(f *vtpmFixture) {
			r := affirmingHostResult(vtpmTestTenant, f.now)
			r.TrustVector.Hardware = results.ValueContraindicated
			r.Status = results.TierContraindicated
			f.results.set(f.hostDigest, r)
		}, ErrVTPMHostResultNotAffirming},
		{"withdrawn", func(f *vtpmFixture) { f.results.set(f.hostDigest, nil) }, ErrVTPMHostResultMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVTPMFixture(t, generateTestECDSAKey(t))
			ctx := context.Background()
			ch, err := f.issuer.Begin(ctx, f.req)
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			tc.mutate(f)
			cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant)
			if !errors.Is(err, tc.want) || cert != nil {
				t.Fatalf("Complete = %v, %v; want %v", cert, err, tc.want)
			}
		})
	}
}

func TestVTPMEK_RefusesFailedActivation(t *testing.T) {
	f := newVTPMFixture(t, generateTestECDSAKey(t))
	ctx := context.Background()
	ch, err := f.issuer.Begin(ctx, f.req)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	wrong := f.activate(t, ch)
	wrong[0] ^= 0xff
	if cert, err := f.issuer.Complete(ctx, ch.ChallengeID, wrong, f.activateHost(t, ch), vtpmTestTenant); !errors.Is(err, ErrTCGActivationSecretMismatch) || cert != nil {
		t.Fatalf("Complete with a wrong secret = %v, %v; want ErrTCGActivationSecretMismatch", cert, err)
	}
	// The challenge is spent: the right secret after a failed activation
	// issues nothing.
	if cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant); !errors.Is(err, ErrTCGEnrollmentNotFound) || cert != nil {
		t.Fatalf("Complete after a failed activation = %v, %v; want ErrTCGEnrollmentNotFound", cert, err)
	}
}

// Begin also challenges the host EK: only the host TPM can recover that
// secret, so a caller that knows the host EK's public key but is not the
// host gets nothing.
func TestVTPMEK_RequiresHostResidency(t *testing.T) {
	f := newVTPMFixture(t, generateTestECDSAKey(t))
	ctx := context.Background()
	ch, err := f.issuer.Begin(ctx, f.req)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if len(ch.HostCredentialBlob) == 0 || len(ch.HostEncryptedSecret) == 0 {
		t.Fatalf("challenge has no host challenge: %+v", ch)
	}
	if bytes.Equal(f.activate(t, ch), f.activateHost(t, ch)) {
		t.Fatal("the vTPM and host challenges protect the same secret")
	}
	// The vTPM's own secret in place of the host's is refused, and the
	// challenge is spent.
	if cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activate(t, ch), vtpmTestTenant); !errors.Is(err, ErrTCGActivationSecretMismatch) || cert != nil {
		t.Fatalf("Complete without the host's secret = %v, %v; want ErrTCGActivationSecretMismatch", cert != nil, err)
	}
	if cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant); !errors.Is(err, ErrTCGEnrollmentNotFound) || cert != nil {
		t.Fatalf("Complete after a failed host activation = %v, %v; want ErrTCGEnrollmentNotFound", cert != nil, err)
	}
}

func TestVTPMEK_CompleteRefusesNoSecretExpiryAndAnotherTenant(t *testing.T) {
	ctx := context.Background()

	f := newVTPMFixture(t, generateTestECDSAKey(t))
	ch, err := f.issuer.Begin(ctx, f.req)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := f.issuer.Complete(ctx, ch.ChallengeID, nil, f.activateHost(t, ch), vtpmTestTenant); !errors.Is(err, ErrTCGActivationSecretRequired) {
		t.Errorf("Complete without a secret = %v, want ErrTCGActivationSecretRequired", err)
	}
	if _, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), nil, vtpmTestTenant); !errors.Is(err, ErrTCGActivationSecretRequired) {
		t.Errorf("Complete without the host's secret = %v, want ErrTCGActivationSecretRequired", err)
	}
	if _, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), "tenant-b"); !errors.Is(err, ErrTCGEnrollmentNotFound) {
		t.Errorf("Complete by another tenant = %v, want ErrTCGEnrollmentNotFound", err)
	}
	// Another tenant's attempt does not spend the owner's challenge.
	if cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant); err != nil || cert == nil {
		t.Errorf("Complete by the owner after another tenant's attempt = %v, %v; want a certificate", cert, err)
	}

	f = newVTPMFixture(t, generateTestECDSAKey(t))
	f.issuer.cfg.MaxResultAge = time.Hour
	ch, err = f.issuer.Begin(ctx, f.req)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	f.now = f.now.Add(pendingEnrollmentTTL)
	if _, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant); !errors.Is(err, ErrTCGEnrollmentExpired) {
		t.Errorf("Complete after the challenge expired = %v, want ErrTCGEnrollmentExpired", err)
	}
}

// A slow host lookup in Complete must not authorize issuance on the clock
// read before it: the challenge expiry and the result's freshness are
// judged at the time the lookup returns.
func TestVTPMEK_CompleteJudgesExpiryAfterSlowHostLookup(t *testing.T) {
	for _, tc := range []struct {
		name         string
		maxResultAge time.Duration
		delay        time.Duration
		want         error
	}{
		{"challenge expires during lookup", time.Hour, pendingEnrollmentTTL, ErrTCGEnrollmentExpired},
		{"result goes stale during lookup", time.Minute, 2 * time.Minute, ErrVTPMHostResultStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVTPMFixture(t, generateTestECDSAKey(t))
			f.issuer.cfg.MaxResultAge = tc.maxResultAge
			ctx := context.Background()
			ch, err := f.issuer.Begin(ctx, f.req)
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			f.results.onLookup = func() { f.now = f.now.Add(tc.delay) }
			cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant)
			if !errors.Is(err, tc.want) || cert != nil {
				t.Fatalf("Complete issued %v, error %v; want %v", cert != nil, err, tc.want)
			}
		})
	}
}

// Begin keeps its own copy of the request: a caller that changes its keys
// after Begin changes neither the certified EK nor the host judged.
func TestVTPMEK_BeginSnapshotsRequestKeys(t *testing.T) {
	f := newVTPMFixture(t, generateTestECDSAKey(t))
	// The request holds its own copy of the EK public key, so changing it
	// leaves the private key that answers the challenge intact.
	ek := f.ekKey.Public().(*ecdsa.PublicKey)
	reqEK := *ek
	f.req.EKPublic = &reqEK
	wantEK := *ek
	hostEK := f.req.HostEKPublic.(*ecdsa.PublicKey)
	ctx := context.Background()
	ch, err := f.issuer.Begin(ctx, f.req)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	reqEK = *generateTestECDSAKey(t).Public().(*ecdsa.PublicKey)
	*hostEK = *generateTestECDSAKey(t).Public().(*ecdsa.PublicKey)
	clear(f.req.ActivationKeyPublic)
	f.req.VMID = "vm-other"

	cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if !wantEK.Equal(cert.PublicKey) {
		t.Error("certified key is not the EK the challenge was built for")
	}
	wantCN := "vm:vm-17@host:" + hex.EncodeToString(f.hostDigest[:])
	if cert.Subject.CommonName != wantCN {
		t.Errorf("Subject CN = %q, want %q", cert.Subject.CommonName, wantCN)
	}
}

// A vTPM EK certificate signed with this CA's endorsement intermediate
// records its tenant, so the tenant can find and revoke it.
func TestVTPMEK_RecordsTenantOfIssuedCertificate(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f *vtpmFixture)
	}{
		{"default endorsement intermediate", func(*testing.T, *vtpmFixture) {}},
		{"explicit own endorsement intermediate", func(_ *testing.T, f *vtpmFixture) {
			f.issuer.cfg.Signer = f.interKey
			f.issuer.cfg.Certificate = f.interCert
		}},
		{"external endorsement intermediate", func(t *testing.T, f *vtpmFixture) {
			other, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
			key, cert, _, err := other.resolveEndorsementSigner(context.Background())
			if err != nil {
				t.Fatalf("resolveEndorsementSigner: %v", err)
			}
			f.issuer.cfg.Signer = key
			f.issuer.cfg.Certificate = cert
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVTPMFixture(t, generateTestECDSAKey(t))
			tc.setup(t, f)
			ctx := context.Background()
			ch, err := f.issuer.Begin(ctx, f.req)
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant)
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			tenant, err := f.ca.CertificateTenant(ctx, cert.SerialNumber)
			if err != nil {
				t.Fatalf("CertificateTenant: %v", err)
			}
			if tenant != vtpmTestTenant {
				t.Errorf("CertificateTenant = %q, want %q", tenant, vtpmTestTenant)
			}
		})
	}
}

// A vTPM EK certificate chains to the same endorsement intermediate as a
// platform EK's; the platform EK paths (EK, AK activation, enrollment)
// must still refuse it, or a vTPM would enroll as a platform TPM.
func TestVTPMEK_PlatformEKVerificationRefusesVirtualEK(t *testing.T) {
	f := newVTPMFixture(t, generateVTPMRSAEK(t))
	ctx := context.Background()
	ch, err := f.issuer.Begin(ctx, f.req)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	vtpmEK, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	f.ca.config.TCGConfig = trustAnchorsFile(t, f.interCert)

	if err := f.ca.verifyEKCertificateChain(issueDefaultEK(t, f.ca), nil); err != nil {
		t.Fatalf("platform EK from the same intermediate refused: %v", err)
	}
	if err := f.ca.verifyEKCertificateChain(vtpmEK, nil); !errors.Is(err, ErrTCGEKCertUntrusted) {
		t.Fatalf("verifyEKCertificateChain(vTPM EK) = %v, want ErrTCGEKCertUntrusted", err)
	}
}

func TestVTPMEK_BeginRefusesInvalidRequests(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(r *VTPMEKRequest)
	}{
		{"no VM id", func(r *VTPMEKRequest) { r.VMID = "" }},
		{"VM id with @", func(r *VTPMEKRequest) { r.VMID = "a@b" }},
		{"VM id with :", func(r *VTPMEKRequest) { r.VMID = "a:b" }},
		{"VM id with space", func(r *VTPMEKRequest) { r.VMID = "a b" }},
		{"no host EK", func(r *VTPMEKRequest) { r.HostEKPublic = nil }},
		{"no vTPM EK", func(r *VTPMEKRequest) { r.EKPublic = nil }},
		{"no activation key", func(r *VTPMEKRequest) { r.ActivationKeyPublic = nil }},
		{"no host activation key", func(r *VTPMEKRequest) { r.HostActivationKeyPublic = nil }},
		{"bad host activation key", func(r *VTPMEKRequest) { r.HostActivationKeyPublic = []byte{1, 2} }},
		{"vTPM EK is the host EK", func(r *VTPMEKRequest) {
			host := *r.HostEKPublic.(*ecdsa.PublicKey)
			r.EKPublic = &host
		}},
		{"bad activation key", func(r *VTPMEKRequest) { r.ActivationKeyPublic = []byte{1, 2} }},
		{"bad manufacturer", func(r *VTPMEKRequest) { r.TPMManufacturer = "IBM" }},
		{"no model", func(r *VTPMEKRequest) { r.TPMModel = "" }},
		{"no version", func(r *VTPMEKRequest) { r.TPMVersion = "" }},
		{"blank model", func(r *VTPMEKRequest) { r.TPMModel = " \t" }},
		{"version not id:", func(r *VTPMEKRequest) { r.TPMVersion = "unknown" }},
		{"version too short", func(r *VTPMEKRequest) { r.TPMVersion = "id:2019102" }},
		{"version not hex", func(r *VTPMEKRequest) { r.TPMVersion = "id:2019102G" }},
		{"version lower-case hex", func(r *VTPMEKRequest) { r.TPMVersion = "id:0000abcd" }},
		{"no revision", func(r *VTPMEKRequest) { r.TPMSpecRevision = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVTPMFixture(t, generateTestECDSAKey(t))
			tc.mutate(f.req)
			if _, err := f.issuer.Begin(context.Background(), f.req); !errors.Is(err, ErrVTPMEKInvalidRequest) {
				t.Fatalf("Begin = %v, want ErrVTPMEKInvalidRequest", err)
			}
		})
	}
}

func TestNewVTPMEKIssuer_RefusesIncompleteConfig(t *testing.T) {
	ca, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
	endorsementKey, endorsementCert, _, err := ca.resolveEndorsementSigner(context.Background())
	if err != nil {
		t.Fatalf("resolveEndorsementSigner: %v", err)
	}
	key := generateTestECDSAKey(t)
	cert := createSelfSignedCACert(t, key)
	src := &fakeHostResults{}
	for _, tc := range []struct {
		name  string
		cfg   VTPMEKIssuerConfig
		cause error
	}{
		{"certificate without signer", VTPMEKIssuerConfig{Certificate: endorsementCert, HostResults: src}, nil},
		{"signer without certificate", VTPMEKIssuerConfig{Signer: endorsementKey, HostResults: src}, nil},
		{"no host results", VTPMEKIssuerConfig{}, nil},
		{"ordinary CA certificate", VTPMEKIssuerConfig{Signer: key, Certificate: cert, HostResults: src}, ErrEndorsementIssuerPurpose},
		{"signer not the certificate's key", VTPMEKIssuerConfig{Signer: key, Certificate: endorsementCert, HostResults: src}, ErrEndorsementIssuerPurpose},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ca.NewVTPMEKIssuer(tc.cfg)
			if !errors.Is(err, ErrVTPMEKNotConfigured) {
				t.Fatalf("NewVTPMEKIssuer = %v, want ErrVTPMEKNotConfigured", err)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Errorf("NewVTPMEKIssuer = %v, want cause %v", err, tc.cause)
			}
		})
	}

	// An explicit endorsement intermediate is accepted.
	if _, err := ca.NewVTPMEKIssuer(VTPMEKIssuerConfig{Signer: endorsementKey, Certificate: endorsementCert, HostResults: src}); err != nil {
		t.Errorf("NewVTPMEKIssuer with the endorsement intermediate = %v", err)
	}

	// A CA without an endorsement intermediate has nothing to sign with.
	plain := createTestCAForTCG(t)
	if plain.config != nil {
		plain.config.Identity = nil
	}
	if _, err := plain.NewVTPMEKIssuer(VTPMEKIssuerConfig{HostResults: src}); !errors.Is(err, ErrVTPMEKNotConfigured) {
		t.Errorf("NewVTPMEKIssuer without an endorsement intermediate = %v, want ErrVTPMEKNotConfigured", err)
	}
}
