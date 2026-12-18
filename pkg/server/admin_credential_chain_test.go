package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type chainCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newChainCert(t *testing.T, cn string, parent *chainCA, isCA bool, serial int64) (*chainCA, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &chainCA{cert: cert, key: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestCompleteAdminCredentialChain_LeafOnlyVerifiesAgainstRootOnlyPool covers
// #3405 (unified_tls.go:258): a leaf-only admin-cert.pem issued by an
// intermediate is completed with that intermediate, so the key pair the SDK
// loads verifies against a pool holding the root alone; a second run changes
// nothing.
func TestCompleteAdminCredentialChain_LeafOnlyVerifiesAgainstRootOnlyPool(t *testing.T) {
	root, rootPEM := newChainCert(t, "root", nil, true, 1)
	policy, policyPEM := newChainCert(t, "policy", root, true, 2)
	issuing, issuingPEM := newChainCert(t, "issuing", policy, true, 3)
	admin, leafPEM := newChainCert(t, "admin", issuing, false, 4)

	dir := t.TempDir()
	certPath := filepath.Join(dir, adminCertFilename)
	keyPath := filepath.Join(dir, adminKeyFilename)
	require.NoError(t, os.WriteFile(certPath, leafPEM, 0o644))
	keyDER, err := x509.MarshalPKCS8PrivateKey(admin.key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))

	rootOnly := x509.NewCertPool()
	rootOnly.AddCert(root.cert)
	verify := func() error {
		pair, err := tls.LoadX509KeyPair(certPath, keyPath)
		require.NoError(t, err)
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		require.NoError(t, err)
		inter := x509.NewCertPool()
		for _, der := range pair.Certificate[1:] {
			c, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			inter.AddCert(c)
		}
		_, err = leaf.Verify(x509.VerifyOptions{Roots: rootOnly, Intermediates: inter,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		return err
	}
	require.Error(t, verify(), "a leaf-only credential fails a root-only pool")

	bundle := append(append(append([]byte{}, issuingPEM...), policyPEM...), rootPEM...)
	require.NoError(t, completeAdminCredentialChain(dir, bundle, embeddedNodeTestLogger()))
	require.NoError(t, verify(), "the completed credential verifies against the root alone")

	held := pemCertificates(mustRead(t, certPath))
	require.Len(t, held, 3, "leaf, issuing CA and policy CA; never the root")
	require.True(t, held[0].Equal(admin.cert))
	require.True(t, held[1].Equal(issuing.cert))
	require.True(t, held[2].Equal(policy.cert))

	before := mustRead(t, certPath)
	require.NoError(t, completeAdminCredentialChain(dir, bundle, embeddedNodeTestLogger()))
	require.Equal(t, before, mustRead(t, certPath), "a complete credential is left as it is")
}

// TestCompleteAdminCredentialChain_ForeignCredentialUnchanged pins that a
// credential that does not chain to the bundle is reported and left alone,
// and that a missing credential is no error.
func TestCompleteAdminCredentialChain_ForeignCredentialUnchanged(t *testing.T) {
	root, rootPEM := newChainCert(t, "root", nil, true, 1)
	_ = root
	other, _ := newChainCert(t, "other", nil, true, 2)
	_, leafPEM := newChainCert(t, "admin", other, false, 3)

	dir := t.TempDir()
	require.NoError(t, completeAdminCredentialChain(dir, rootPEM, embeddedNodeTestLogger()))

	certPath := filepath.Join(dir, adminCertFilename)
	require.NoError(t, os.WriteFile(certPath, leafPEM, 0o644))
	require.NoError(t, completeAdminCredentialChain(dir, rootPEM, embeddedNodeTestLogger()))
	require.Equal(t, leafPEM, mustRead(t, certPath))
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test temp file
	require.NoError(t, err)
	return data
}
