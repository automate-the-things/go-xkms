package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// The unified listener keeps an online-root deployment's intermediates as
// client trust anchors, so a client that sends only its leaf still verifies
// after an upgrade; an offline hierarchy anchors at its root only (#3413).
func TestUnifiedClientCAPool_IntermediateAnchorsOnlyOnline(t *testing.T) {
	rootKey, rootCert, rootPEM := generateCAKeyAndCert(t, "root-ca")
	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3413),
		Subject:               pkix.Name{CommonName: "issuing-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	require.NoError(t, err)
	interCert, err := x509.ParseCertificate(interDER)
	require.NoError(t, err)
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER}), rootPEM...)
	leaf := issueLeafCertSignedBy(t, interCert, interKey, "admin-client")
	leafOnly := x509.VerifyOptions{KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}

	online := newTLSTestServer(t, &config.Config{CA: &ca.MultiIdentityCAConfig{
		Identity: []ca.Identity{{IsRoot: true}},
	}})
	pool, err := online.unifiedClientCAPool(fakeBundleSource{pem: bundle})
	require.NoError(t, err)
	leafOnly.Roots = pool
	_, err = leaf.Verify(leafOnly)
	assert.NoError(t, err, "an online-root client sending only its leaf still verifies")

	offline := newTLSTestServer(t, &config.Config{CA: &ca.MultiIdentityCAConfig{
		Identity: []ca.Identity{{IsRoot: true, CertificateFile: "root.pem"}},
	}})
	pool, err = offline.unifiedClientCAPool(fakeBundleSource{pem: bundle})
	require.NoError(t, err)
	leafOnly.Roots = pool
	_, err = leaf.Verify(leafOnly)
	assert.Error(t, err, "an offline hierarchy anchors at its root only")
	intermediates := x509.NewCertPool()
	intermediates.AddCert(interCert)
	leafOnly.Intermediates = intermediates
	_, err = leaf.Verify(leafOnly)
	assert.NoError(t, err, "a client presenting its intermediate verifies to the offline root")
}
