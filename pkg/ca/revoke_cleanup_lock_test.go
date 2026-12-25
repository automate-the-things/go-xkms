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
	"crypto"
	"crypto/x509"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// pausingSignerKeyStore makes the next Signer call, once pause is set,
// acquire the key and then send on acquired and wait on release before
// returning it. Every other call delegates.
type pausingSignerKeyStore struct {
	xkms.Backend
	pause    atomic.Bool
	acquired chan struct{}
	release  chan struct{}
}

func (p *pausingSignerKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	signer, err := p.Backend.Signer(ctx, attrs)
	if p.pause.CompareAndSwap(true, false) {
		p.acquired <- struct{}{}
		<-p.release
	}
	return signer, err
}

// TestRevokeCert_WaitsForSameNameIssuance: a same-name issuance that has
// acquired the key, but has not yet signed its certificate or written its
// records, must not lose the key or the certificate to
// a revocation cleanup that runs meanwhile. The cleanup does not finish
// until the issuance is released; it then sees the new certificate and
// keeps what it uses.
func TestRevokeCert_WaitsForSameNameIssuance(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "issuance-race.example.com"
	certA, attrs := issueServerKeyedCert(t, ca, cn)
	require.NoError(t, ca.certStore.DeleteCertificate(cn))

	keys := &pausingSignerKeyStore{
		Backend:  ca.keyStore,
		acquired: make(chan struct{}),
		release:  make(chan struct{}),
	}
	ca.keyStore = keys
	keys.pause.Store(true)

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

	// The issuance has acquired the key; it waits before signing, and so
	// before its key record and the publication.
	<-keys.acquired

	revoked := make(chan error, 1)
	go func() {
		revoked <- ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true})
	}()

	select {
	case err := <-revoked:
		t.Fatalf("the cleanup finished while the issuance held the key: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(keys.release)

	certB := <-issued
	require.NotNil(t, certB)
	require.NoError(t, <-revoked)

	requireReplacementIntact(t, ca, certB, attrs)
}
