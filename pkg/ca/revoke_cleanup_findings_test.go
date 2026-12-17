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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// foreignCertWithSerial returns a self-signed certificate, from an issuer
// other than the CA, carrying cn and serial.
func foreignCertWithSerial(t *testing.T, cn string, serial *big.Int) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).Set(serial),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: "foreign-issuer"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// TestRevokeCert_KeepsImportedCertificateWithTheSameSerial: a certificate of
// another issuer stored since under the revoked one's name, with the same
// serial, is not the revoked certificate and survives the cleanup (#3367).
func TestRevokeCert_KeepsImportedCertificateWithTheSameSerial(t *testing.T) {
	ca := setupTestCA(t)
	const cn = "same-serial.example.com"
	cert, _ := issueServerKeyedCert(t, ca, cn)

	imported := foreignCertWithSerial(t, cn, cert.SerialNumber)
	require.NoError(t, ca.certStore.StoreCertificate(imported))

	require.NoError(t, ca.RevokeCert(context.Background(), cert, RevokeOptions{DeleteKeys: true}))

	stored, err := ca.certStore.GetCertificate(cn)
	require.NoError(t, err, "the imported certificate must survive the cleanup")
	assert.True(t, stored.Equal(imported))
}
