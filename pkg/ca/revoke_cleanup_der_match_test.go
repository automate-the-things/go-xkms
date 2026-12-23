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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestRevokeCert_KeepsOtherIssuersCertificateWithSameSerial: a certificate
// from another issuer, stored under the revoked certificate's name with the
// same serial and the same public key, is not the revoked certificate. The
// cleanup keeps it and the key it uses.
func TestRevokeCert_KeepsOtherIssuersCertificateWithSameSerial(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "same-serial.example.com"
	certA, attrs := issueServerKeyedCert(t, ca, cn)

	otherIssuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuerTmpl := &x509.Certificate{
		SerialNumber:          certA.SerialNumber,
		Subject:               pkix.Name{CommonName: "Other Issuer"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: certA.SerialNumber,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, issuerTmpl, certA.PublicKey, otherIssuerKey)
	require.NoError(t, err)
	other, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.False(t, bytes.Equal(other.Raw, certA.Raw))
	require.NoError(t, ca.certStore.StoreCertificate(other))

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	stored, err := ca.certStore.GetCertificate(cn)
	require.NoError(t, err, "the other issuer's certificate is still stored")
	require.True(t, bytes.Equal(stored.Raw, other.Raw))
	_, err = ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err, "the key the other certificate uses is kept")
}
