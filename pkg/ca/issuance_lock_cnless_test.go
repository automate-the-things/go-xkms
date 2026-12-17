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
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// requireWaitsOnLock holds the issuance lock of name, starts write, and
// requires write to wait until the lock is released and then succeed: a
// write that does not take name's lock finishes while it is held.
func requireWaitsOnLock(t *testing.T, name string, write func() error) {
	t.Helper()
	require.NotEmpty(t, name)
	unlock := issuanceLocks.lock(name)
	done := make(chan error, 1)
	go func() { done <- write() }()
	select {
	case err := <-done:
		unlock()
		t.Fatalf("the write finished (err=%v) while the issuance lock of %q was held", err, name)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("the write did not finish after the lock was released")
	}
}

// TestIssuanceLock_CNLessWritesTakeTheThumbprintLock: a CN-less certificate
// is stored under its SPKI thumbprint, the name RevokeCert's cleanup locks;
// direct CSR signing and PEM import of one take that lock (#3323).
func TestIssuanceLock_CNLessWritesTakeTheThumbprintLock(t *testing.T) {
	ctx := context.Background()

	t.Run("SignCSR", func(t *testing.T) {
		ca := setupTestCA(t)
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			DNSNames: []string{"cnless-sign.example.com"},
		}, key)
		require.NoError(t, err)
		csr, err := x509.ParseCertificateRequest(der)
		require.NoError(t, err)
		thumbprint := certstore.CertificateKey(&x509.Certificate{RawSubjectPublicKeyInfo: csr.RawSubjectPublicKeyInfo})
		csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})

		var signed *x509.Certificate
		requireWaitsOnLock(t, thumbprint, func() error {
			var err error
			signed, err = ca.SignCSR(ctx, csrPEM, &SignOptions{TenantID: testTenant})
			return err
		})
		require.Empty(t, signed.Subject.CommonName)
		require.Equal(t, thumbprint, certstore.CertificateKey(signed), "the lock taken must be the store key of the signed certificate")
	})

	t.Run("ImportCertificatePEM", func(t *testing.T) {
		ca := setupTestCA(t)
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(4242),
			DNSNames:     []string{"cnless-import.example.com"},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

		requireWaitsOnLock(t, certstore.CertificateKey(cert), func() error {
			return ca.ImportCertificatePEM(ctx, "cnless-import-alias", pemBytes)
		})
	})
}
