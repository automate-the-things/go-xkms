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
	"crypto"
	"crypto/x509"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// cleanupWindowKeyStore runs onFirstSigner inside the first Signer call,
// which is the revocation cleanup reading the key it is about to delete.
type cleanupWindowKeyStore struct {
	xkms.Backend
	fired         atomic.Bool
	onFirstSigner func()
}

func (k *cleanupWindowKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	s, err := k.Backend.Signer(ctx, attrs)
	// Not sync.Once: Once would hold the hook's own Signer calls until
	// the hook returned, closing the window it opens.
	if k.fired.CompareAndSwap(false, true) {
		k.onFirstSigner()
	}
	return s, err
}

// TestRevokeCert_ConcurrentCleanupKeepsTheReissuedKey: a retried cleanup and
// a reissuance under the same name run between one cleanup's read of the
// revoked key and its delete. The delete must not remove the replacement
// key or certificate the reissuance stored.
func TestRevokeCert_ConcurrentCleanupKeepsTheReissuedKey(t *testing.T) {
	ca := setupTestCA(t)
	const cn = "revoke-race.example.com"
	cert, attrs := issueServerKeyedCert(t, ca, cn)

	var (
		wg       sync.WaitGroup
		reissued *x509.Certificate
		issueErr error
	)
	ks := &cleanupWindowKeyStore{Backend: ca.keyStore}
	ks.onFirstSigner = func() {
		done := make(chan struct{})
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(done)
			// A retried revoke reports "already revoked" (plus whatever
			// its cleanup found); only the state it leaves matters here.
			_ = ca.RevokeCert(context.Background(), cert, RevokeOptions{DeleteKeys: true})
			again := *attrs
			res, err := ca.IssueCertificate(context.Background(), &CertificateRequest{
				TenantID:      testTenant,
				Subject:       Subject{CommonName: cn},
				Valid:         365,
				KeyAttributes: &again,
			})
			issueErr = err
			if err == nil {
				reissued = res.Certificate
			}
		}()
		// Give the retry and the reissuance the window; a correct CA
		// holds them off until this cleanup has finished.
		select {
		case <-done:
		case <-time.After(300 * time.Millisecond):
		}
	}
	ca.keyStore = ks

	// The first cleanup's own error is the retry's "already revoked"
	// at most; what matters is the state both leave behind.
	_ = ca.RevokeCert(context.Background(), cert, RevokeOptions{DeleteKeys: true})
	wg.Wait()
	require.NoError(t, issueErr)
	require.NotNil(t, reissued)

	held, err := ca.keyStore.Signer(context.Background(), attrs)
	require.NoError(t, err, "the reissued key must survive the concurrent cleanup")
	assert.True(t, sameRevokedPublicKey(held.Public(), reissued.PublicKey))

	stored, err := ca.certStore.GetCertificate(cn)
	require.NoError(t, err, "the reissued certificate must survive the concurrent cleanup")
	assert.Equal(t, 0, stored.SerialNumber.Cmp(reissued.SerialNumber))
}
