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
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// TestRevokeCert_DeletesCertificateWithoutCommonName: a certificate with an
// empty subject is stored under its certstore.CertificateKey (the SPKI
// thumbprint), so the cleanup looks it up and deletes it under that key.
func TestRevokeCert_DeletesCertificateWithoutCommonName(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x3327_0006),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Empty(t, cert.Subject.CommonName)

	name := certstore.CertificateKey(cert)
	require.NoError(t, ca.certStore.StoreCertificate(cert))
	_, err = ca.certStore.GetCertificate(name)
	require.NoError(t, err, "the certificate is stored under its CertificateKey")

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonCessationOfOperation, DeleteKeys: true}))

	_, err = ca.certStore.GetCertificate(name)
	require.ErrorIs(t, err, certstore.ErrCertNotFound, "the certificate is deleted under its CertificateKey")
}
