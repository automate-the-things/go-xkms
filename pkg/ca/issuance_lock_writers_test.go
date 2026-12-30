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
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestIssueSubordinateCA_PublishesUnderTheNameLock: a subordinate CA
// certificate is published under the issuance lock of its name, so a
// revocation cleanup of an older certificate with that name waits for the
// publication and leaves the subordinate's certificate in place.
func TestIssueSubordinateCA_PublishesUnderTheNameLock(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "Guarded Subordinate"

	older, _ := issueServerKeyedCert(t, ca, cn)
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
		key := newECKey(t, elliptic.P256())
		cert, err := ca.IssueSubordinateCA(context.Background(), &SubordinateCARequest{
			Subject:   pkix.Name{CommonName: cn},
			PublicKey: key.Public(),
			NameConstraints: &NameConstraints{
				PermittedDNSDomains: []string{"guarded.example.com"},
			},
			Validity: 30 * 24 * time.Hour,
		})
		if err != nil {
			t.Errorf("issue subordinate: %v", err)
			issued <- nil
			return
		}
		issued <- cert
	}()

	// The subordinate certificate is signed and waits to be published.
	select {
	case <-store.storing:
	case <-issued:
		t.Fatal("the subordinate issuance ended before publishing")
	}

	revoked := make(chan error, 1)
	go func() {
		revoked <- ca.RevokeCert(ctx, older, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true})
	}()
	select {
	case <-revoked:
		close(store.release)
		<-issued
		t.Fatal("the cleanup of the name ran while the subordinate was being published under it")
	case <-time.After(300 * time.Millisecond):
	}
	close(store.release)

	sub := <-issued
	require.NotNil(t, sub)
	require.NoError(t, <-revoked)
	stored, err := ca.certStore.GetCertificate(cn)
	require.NoError(t, err, "the subordinate certificate stays published")
	require.Zero(t, stored.SerialNumber.Cmp(sub.SerialNumber))
}
