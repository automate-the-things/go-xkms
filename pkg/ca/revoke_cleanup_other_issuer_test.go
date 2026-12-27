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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestRevokeCert_KeepsKeyOtherIssuerCertifiesUnderRevokedSerial: another
// issuer certified the revoked certificate's key under another subject and
// the same serial. This CA's revocation of that serial says nothing about
// the other issuer's certificate, which stays a live user of the key, so
// the key is kept.
func TestRevokeCert_KeepsKeyOtherIssuerCertifiesUnderRevokedSerial(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	cert, attrs := issueServerKeyedCert(t, ca, "other-issuer-key.example.com")

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuer := &x509.Certificate{
		SerialNumber:          cert.SerialNumber,
		Subject:               pkix.Name{CommonName: "Other Issuer"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	tmpl := &x509.Certificate{
		SerialNumber: cert.SerialNumber,
		Subject:      pkix.Name{CommonName: "other-issuer-subject.example.com"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, cert.PublicKey, issuerKey)
	require.NoError(t, err)
	other, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.NoError(t, ca.certStore.StoreCertificate(other))

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}))

	_, err = ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err, "the key another issuer's certificate uses is kept")
}
