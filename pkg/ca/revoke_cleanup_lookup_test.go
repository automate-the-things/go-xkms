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
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// errCertLookup is the failure cleanupCertStore reports from GetCertificate.
var errCertLookup = errors.New("certificate lookup failed")

// cleanupCertStore wraps a certstore.CertStore so revocation-cleanup tests
// can fail GetCertificate or pause StoreCertificate on demand. Every other
// method delegates unchanged.
type cleanupCertStore struct {
	certstore.CertStore
	failGet atomic.Bool
	// pause, when set, makes the next StoreCertificate send on storing and
	// then wait on release before publishing.
	pause   atomic.Bool
	storing chan struct{}
	release chan struct{}
}

func (c *cleanupCertStore) GetCertificate(cn string) (*x509.Certificate, error) {
	if c.failGet.Load() {
		return nil, errCertLookup
	}
	return c.CertStore.GetCertificate(cn)
}

func (c *cleanupCertStore) StoreCertificate(cert *x509.Certificate) error {
	if c.pause.CompareAndSwap(true, false) {
		c.storing <- struct{}{}
		<-c.release
	}
	return c.CertStore.StoreCertificate(cert)
}

// issueWithKeyAttrs issues a certificate for subject cn whose key the CA
// generates (or reuses) under attrs.
func issueWithKeyAttrs(t *testing.T, ca *CA, cn string, attrs *types.KeyAttributes) *x509.Certificate {
	t.Helper()
	issued, err := ca.IssueCertificate(context.Background(), &CertificateRequest{
		TenantID:      testTenant,
		Subject:       Subject{CommonName: cn},
		Valid:         365,
		KeyAttributes: attrs,
	})
	require.NoError(t, err)
	return issued.Certificate
}

// TestRevokeCert_CertificateLookupFailureStopsCleanup: when the certificate
// store cannot be read, the cleanup cannot tell whether a replacement uses
// the key, so it deletes nothing and returns the lookup error.
func TestRevokeCert_CertificateLookupFailureStopsCleanup(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "lookup-failure.example.com"
	certA, _ := issueServerKeyedCert(t, ca, cn)
	require.NoError(t, ca.certStore.DeleteCertificate(cn))
	certB, attrs := issueServerKeyedCert(t, ca, cn)

	store := &cleanupCertStore{CertStore: ca.certStore}
	ca.certStore = store
	store.failGet.Store(true)

	err := ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true})
	require.ErrorIs(t, err, errCertLookup)

	store.failGet.Store(false)
	requireReplacementIntact(t, ca, certB, attrs)
}
