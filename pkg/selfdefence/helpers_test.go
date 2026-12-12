package selfdefence

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// testPurpose is the trust-root purpose the tests file tenant roots under.
const testPurpose = truststore.PurposeUserCA

var testNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

var serial atomic.Int64

// testCA is a CA generated at test time.
type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             testNow.Add(-time.Hour),
		NotAfter:              testNow.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

// intermediate issues a CA certificate under ca.
func (ca *testCA) intermediate(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             testNow.Add(-time.Hour),
		NotAfter:              testNow.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

// testSigner is a tenant signer: a key and the chain that certifies it.
type testSigner struct {
	key   crypto.Signer
	chain []*x509.Certificate
}

// signer issues a leaf certificate for a new ECDSA key with the given OUs.
func (ca *testCA) signer(t *testing.T, ous ...string) *testSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return ca.certify(t, key, testNow.Add(24*time.Hour), ous...)
}

// certify issues a code-signing leaf certificate for key; an intermediate CA
// appends itself to the chain.
func (ca *testCA) certify(t *testing.T, key crypto.Signer, notAfter time.Time, ous ...string) *testSigner {
	t.Helper()
	return ca.certifyEKU(t, key, notAfter, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, ous...)
}

// signerEKU issues a leaf certificate for a new ECDSA key with the given
// extended key usages (none for nil) and OUs.
func (ca *testCA) signerEKU(t *testing.T, ekus []x509.ExtKeyUsage, ous ...string) *testSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return ca.certifyEKU(t, key, testNow.Add(24*time.Hour), ekus, ous...)
}

func (ca *testCA) certifyEKU(t *testing.T, key crypto.Signer, notAfter time.Time, ekus []x509.ExtKeyUsage, ous ...string) *testSigner {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)),
		Subject:      pkix.Name{CommonName: "signer", OrganizationalUnit: ous},
		NotBefore:    testNow.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  ekus,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{leaf}
	if ca.cert.Subject.CommonName != ca.cert.Issuer.CommonName {
		chain = append(chain, ca.cert)
	}
	return &testSigner{key: key, chain: chain}
}

// sign signs payload as an artefact of kind with the signer's key.
func (s *testSigner) sign(t *testing.T, kind Kind, payload []byte) Signature {
	t.Helper()
	payload, err := SignedBytes(kind, payload)
	if err != nil {
		t.Fatal(err)
	}
	switch k := s.key.(type) {
	case ed25519.PrivateKey:
		return Signature{Chain: s.chain, Algorithm: x509.PureEd25519, Value: ed25519.Sign(k, payload)}
	default:
		digest := sha256.Sum256(payload)
		sig, err := s.key.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		return Signature{Chain: s.chain, Algorithm: x509.ECDSAWithSHA256, Value: sig}
	}
}

// fakeRoots is a trust-root store holding certificates by purpose.
type fakeRoots struct {
	byPurpose map[truststore.CertPurpose][]*x509.Certificate
	err       error
}

func (f *fakeRoots) CertificatesByPurpose(p truststore.CertPurpose) ([]*x509.Certificate, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.byPurpose[p], nil
}

func rootsOf(certs ...*x509.Certificate) *fakeRoots {
	return &fakeRoots{byPurpose: map[truststore.CertPurpose][]*x509.Certificate{testPurpose: certs}}
}

func newTestVerifier(t *testing.T, roots RootSource) *Verifier {
	t.Helper()
	v, err := NewVerifier(VerifierConfig{Roots: roots, Purpose: testPurpose, Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	return v
}
