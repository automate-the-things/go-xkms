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

package server

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestAwaitIssuedTLSServerCert_RetriesTransientInstallFailure (#3426): a
// failure to install the CA-issued certificate into the unified provider is
// retried until the provider accepts it, never left to the bootstrap
// certificate until restart.
func TestAwaitIssuedTLSServerCert_RetriesTransientInstallFailure(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	s.caAwaitRetryInterval = 5 * time.Millisecond
	var ensures, upgrades atomic.Int32
	s.ensureTLSCertFn = func(tlsBootstrapCA, types.StoreType) error {
		ensures.Add(1)
		return nil
	}
	s.upgradeTLSCertFn = func(caBundleSource) error {
		if upgrades.Add(1) < 3 {
			return errors.New("transient backend read failure")
		}
		return nil
	}

	s.awaitIssuedTLSServerCert(nil, types.StoreType(""))
	require.Eventually(t, func() bool { return upgrades.Load() == 3 }, 5*time.Second, 5*time.Millisecond)
	s.cancel()
	s.wg.Wait()
	assert.Equal(t, int32(3), upgrades.Load(), "the worker stops once the certificate is installed")
	assert.Equal(t, int32(1), ensures.Load(), "an issued certificate is not re-issued for an install retry")
}

// TestAwaitIssuedTLSServerCert_PublishesBootstrapBundleAfterImport (#3426):
// Start found the CA waiting and left the bootstrap bundle unpublished; once
// the import completes the worker publishes it, so GET /v1/ca/bootstrap
// serves the CA bundle.
func TestAwaitIssuedTLSServerCert_PublishesBootstrapBundleAfterImport(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	s.caAwaitRetryInterval = 5 * time.Millisecond
	_, caCert := generateSelfSignedCert(t)
	mock := &mockTrustedCA{caCert: caCert, caBundlePEM: []byte("bundle-pem")}
	s.ca = mock
	s.caBundlePending = true
	s.ensureTLSCertFn = func(tlsBootstrapCA, types.StoreType) error { return nil }
	s.upgradeTLSCertFn = func(caBundleSource) error { return nil }

	_, err := s.bootstrapCABundle(t.Context())
	require.ErrorIs(t, err, ErrBootstrapCABundleUnavailable)

	s.awaitIssuedTLSServerCert(mock, types.StoreType(""))
	// The CA has not completed its import: nothing is published yet.
	time.Sleep(30 * time.Millisecond)
	_, err = s.bootstrapCABundle(t.Context())
	require.ErrorIs(t, err, ErrBootstrapCABundleUnavailable)

	s.caReadyMu.Lock()
	mock.initialized = true
	s.caReadyMu.Unlock()
	require.Eventually(t, func() bool {
		bundle, err := s.bootstrapCABundle(t.Context())
		return err == nil && len(bundle) > 0
	}, 5*time.Second, 5*time.Millisecond)
	s.cancel()
	s.wg.Wait()
	s.caReadyMu.Lock()
	defer s.caReadyMu.Unlock()
	assert.False(t, s.caBundlePending)
}
