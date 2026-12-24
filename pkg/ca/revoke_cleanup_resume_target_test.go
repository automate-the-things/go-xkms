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

// TestRevokeCert_RepeatedRevocationDeletesNothing: a revocation whose
// cleanup stopped on a certificate store fault is recorded; a repeated
// revocation, of that certificate or of another issuer's certificate with
// the same serial, is refused as already revoked and deletes nothing.
func TestRevokeCert_RepeatedRevocationDeletesNothing(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	certA, _ := issueServerKeyedCert(t, ca, "resume-target-a.example.com")
	store := &cleanupCertStore{CertStore: ca.certStore}
	ca.certStore = store
	opts := RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}

	store.failGet.Store(true)
	require.ErrorIs(t, ca.RevokeCert(ctx, certA, opts), errCertLookup)
	store.failGet.Store(false)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: certA.SerialNumber,
		Subject:      pkix.Name{CommonName: "resume-target-b.example.com"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	certB, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.NoError(t, ca.certStore.StoreCertificate(certB))

	require.ErrorIs(t, ca.RevokeCert(ctx, certB, opts), ErrAlreadyRevoked)
	_, err = ca.certStore.GetCertificate(certB.Subject.CommonName)
	require.NoError(t, err, "the other issuer's certificate is kept")

	require.ErrorIs(t, ca.RevokeCert(ctx, certA, opts), ErrAlreadyRevoked, "a repeated revocation is refused")
	_, err = ca.certStore.GetCertificate(certA.Subject.CommonName)
	require.NoError(t, err, "a repeated revocation deletes nothing")
}
