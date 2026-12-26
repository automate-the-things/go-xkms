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
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestIssuanceLocks_SharedByCAsOverTheSameStores: two CAs in one process
// over the same certificate and revocation stores share the issuance locks,
// so a revocation cleanup through one waits for a publication through the
// other under the same name and leaves the new certificate in place.
func TestIssuanceLocks_SharedByCAsOverTheSameStores(t *testing.T) {
	ca1 := setupTestCA(t)
	ctx := context.Background()
	const cn = "shared-guard.example.com"

	// Both CAs use one store value from their first issuance on.
	store := &cleanupCertStore{
		CertStore: ca1.certStore,
		storing:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	ca1.certStore = store

	older, _ := issueServerKeyedCert(t, ca1, cn)
	require.NoError(t, store.DeleteCertificate(cn))

	ca2 := &CA{
		keyStore:        ca1.keyStore,
		keystoreMap:     ca1.keystoreMap,
		certStore:       store,
		config:          ca1.config,
		revocationStore: ca1.revocationStore,
		revocations:     make(map[string]*RevocationInfo),
		serialGen:       ca1.serialGen,
		profiles:        ca1.profiles,
	}
	require.NoError(t, ca2.Load(ctx))

	store.pause.Store(true)
	issued := make(chan *x509.Certificate, 1)
	go func() {
		cert, _ := issueServerKeyedCertAsync(ca1, cn)
		issued <- cert
	}()

	select {
	case <-store.storing:
	case <-issued:
		t.Fatal("the issuance ended before publishing")
	}

	revoked := make(chan error, 1)
	go func() {
		revoked <- ca2.RevokeCert(ctx, older, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true})
	}()
	select {
	case <-revoked:
		close(store.release)
		<-issued
		t.Fatal("the other CA's cleanup of the name ran while the certificate was being published under it")
	case <-time.After(300 * time.Millisecond):
	}
	close(store.release)

	cert := <-issued
	require.NotNil(t, cert)
	require.NoError(t, <-revoked)
	stored, err := store.GetCertificate(cn)
	require.NoError(t, err, "the new certificate stays published")
	require.Zero(t, stored.SerialNumber.Cmp(cert.SerialNumber))
}

// issueServerKeyedCertAsync is issueServerKeyedCert for a goroutine: it
// returns the error instead of failing the test.
func issueServerKeyedCertAsync(ca *CA, cn string) (*x509.Certificate, error) {
	attrs := sharedKeyAttrs(cn)
	issued, err := ca.IssueCertificate(context.Background(), &CertificateRequest{
		TenantID:      testTenant,
		Subject:       Subject{CommonName: cn},
		Valid:         365,
		KeyAttributes: attrs,
	})
	if err != nil {
		return nil, err
	}
	return issued.Certificate, nil
}
