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

// TestRevokeCert_WaitsForSameNameIssuance: a same-name issuance that has
// acquired the key but not yet published its certificate must not lose the
// key or the certificate to a revocation cleanup that runs meanwhile. The
// cleanup waits for the issuance, then sees the new certificate and keeps
// what it uses.
func TestRevokeCert_WaitsForSameNameIssuance(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "issuance-race.example.com"
	certA, attrs := issueServerKeyedCert(t, ca, cn)
	require.NoError(t, ca.certStore.DeleteCertificate(cn))

	store := &cleanupCertStore{
		CertStore: ca.certStore,
		storing:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	ca.certStore = store
	store.pause.Store(true)

	issued := make(chan *x509.Certificate, 1)
	go func() {
		got, err := ca.IssueCertificate(context.Background(), &CertificateRequest{
			TenantID:      testTenant,
			Subject:       Subject{CommonName: cn},
			Valid:         365,
			KeyAttributes: attrs,
		})
		if err != nil {
			t.Errorf("issue replacement: %v", err)
			issued <- nil
			return
		}
		issued <- got.Certificate
	}()

	// The issuance holds the key and has signed the certificate; it waits
	// before publishing it.
	<-store.storing

	revoked := make(chan error, 1)
	go func() {
		revoked <- ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true})
	}()

	var revokeErr error
	revokeDone := false
	select {
	case revokeErr = <-revoked:
		revokeDone = true
	case <-time.After(300 * time.Millisecond):
	}
	close(store.release)

	certB := <-issued
	require.NotNil(t, certB)
	if !revokeDone {
		revokeErr = <-revoked
	}
	require.NoError(t, revokeErr)

	requireReplacementIntact(t, ca, certB, attrs)
}
