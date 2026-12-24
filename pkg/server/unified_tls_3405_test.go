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

	"github.com/stretchr/testify/require"
)

// TestAddBundleRoots_RefusesBundleWithoutRoot covers #3405
// (unified_tls.go:288): a bundle that parses but holds no self-signed root
// must be refused so the caller keeps its existing pool.
func TestAddBundleRoots_RefusesBundleWithoutRoot(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	subKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	subTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "issuing"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	subDER, err := x509.CreateCertificate(rand.Reader, subTmpl, root, &subKey.PublicKey, rootKey)
	require.NoError(t, err)

	intermediateOnly := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: subDER})
	pool := x509.NewCertPool()
	require.Error(t, addBundleRoots(pool, intermediateOnly))

	full := append(intermediateOnly, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)
	require.NoError(t, addBundleRoots(x509.NewCertPool(), full))
	require.NoError(t, addBundleRoots(x509.NewCertPool(), nil))
}
