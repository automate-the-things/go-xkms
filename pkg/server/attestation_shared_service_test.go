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
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestBuildAttestationAppraiser_MissingAdmissionStoreIsAResultsError proves
// a shared service without the admission stores this server has refuses
// attestation.results with the results-configuration sentinel.
func TestBuildAttestationAppraiser_MissingAdmissionStoreIsAResultsError(t *testing.T) {
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })

	borrowed, err := xkms.NewService(&xkms.ServiceConfig{Backends: srv.backends, DefaultBackend: srv.defaultBackendName})
	require.NoError(t, err)
	srv.config.Attestation = &config.AttestationConfig{Results: &config.AttestationResultsConfig{
		Issuer: "xkms-verifier", Backend: "software", KeyID: "verifier-results",
		SignatureAlgorithm: string(types.SigECDSAWithSHA256),
	}}
	_, err = srv.buildAttestationAppraiser(borrowed)
	require.ErrorIs(t, err, errResultKeyStoresMissing)
	assert.ErrorIs(t, err, config.ErrAttestationResults)
}

// TestClaimXKMSService_ConcurrentConstructorsClaimOnce proves two
// constructors that both find no service build and own one service between
// them: only one of them claims it.
func TestClaimXKMSService_ConcurrentConstructorsClaimOnce(t *testing.T) {
	srv, err := New(createMinimalConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	serviceConfig := &xkms.ServiceConfig{Backends: srv.backends, DefaultBackend: srv.defaultBackendName}
	// Free the process-wide service so both constructors find none.
	xkms.Release(srv.initializedService)

	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	initialize := initializeXKMSService
	initializeXKMSService = func(cfg *xkms.ServiceConfig) error {
		arrived <- struct{}{}
		select {
		case <-release:
		case <-time.After(300 * time.Millisecond):
		}
		return initialize(cfg)
	}
	t.Cleanup(func() { initializeXKMSService = initialize })
	go func() {
		defer close(release)
		for range 2 {
			select {
			case <-arrived:
			case <-time.After(300 * time.Millisecond):
				return
			}
		}
	}()

	type claim struct {
		svc   *xkms.XKMSService
		owned bool
		err   error
	}
	claims := make([]claim, 2)
	var wg sync.WaitGroup
	for i := range claims {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc, owned, err := claimXKMSService(serviceConfig)
			claims[i] = claim{svc: svc, owned: owned, err: err}
		}()
	}
	wg.Wait()
	owners := 0
	for _, c := range claims {
		require.NoError(t, c.err)
		if c.owned {
			owners++
		}
	}
	require.NotNil(t, claims[0].svc)
	t.Cleanup(func() { xkms.Release(claims[0].svc) })
	assert.Same(t, claims[0].svc, claims[1].svc)
	assert.Equal(t, 1, owners, "one service must have one owner")
}

// TestNew_SuccessfulStartKeepsTheSharedServicesKeyStores proves a server
// that starts over a service another server built leaves the service's
// key-version and key-policy stores, the ones its key material and the
// results-key probe belong with.
func TestNew_SuccessfulStartKeepsTheSharedServicesKeyStores(t *testing.T) {
	first := createMinimalConfig(t)
	first.CA = testFirstBootCAConfig()
	srv1, err := New(first)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv1.Shutdown()) })
	published := srv1.XKMSService()
	require.NotNil(t, published)
	versions, policies := published.KeyVersionStore(), published.KeyPolicyStore()
	require.NotNil(t, versions)
	require.NotNil(t, policies)

	second := createMinimalConfig(t)
	second.CA = testFirstBootCAConfig()
	srv2, err := New(second)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv2.Shutdown()) })
	require.Same(t, published, srv2.XKMSService())
	assert.Same(t, versions, published.KeyVersionStore(), "a second start replaced the shared service's key-version store")
	assert.Same(t, policies, published.KeyPolicyStore(), "a second start replaced the shared service's key-policy store")
}

// TestNew_SharedServiceGetsAnchorsOnlyWithTheNewCA proves a server starting
// over a service another server built sets its attestation anchors only
// once its own CA is in the service: the running server's CA never checks
// attestations against them.
func TestNew_SharedServiceGetsAnchorsOnlyWithTheNewCA(t *testing.T) {
	first := createMinimalConfig(t)
	first.CA = testFirstBootCAConfig()
	srv1, err := New(first)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv1.Shutdown()) })
	published := srv1.XKMSService()
	require.NotNil(t, published)
	require.Empty(t, published.AttestationFormats())

	var formatsBeforeWire []string
	wire := wireComposedStores
	wireComposedStores = func(stores *compose.Stores, svc *xkms.XKMSService) {
		formatsBeforeWire = svc.AttestationFormats()
		wire(stores, svc)
	}
	t.Cleanup(func() { wireComposedStores = wire })

	second := createMinimalConfig(t)
	second.CA = testFirstBootCAConfig()
	second.Attestation = &config.AttestationConfig{Formats: map[string]*truststore.Config{
		"tpm2": {ExternalRootPaths: []string{writeStartupRootPEM(t, "shared-service-tpm-root")}},
	}}
	srv2, err := New(second)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv2.Shutdown()) })
	require.Same(t, published, srv2.XKMSService())
	assert.Empty(t, formatsBeforeWire, "the running server's CA saw the next server's anchors")
	assert.Contains(t, published.AttestationFormats(), "tpm2")
}

// nonceDB is one nonce database; nonceDBView is one server's store over it.
type nonceDB struct {
	mu      sync.Mutex
	claimed map[string]bool
	err     error
}

type nonceDBView struct{ db *nonceDB }

func (v nonceDBView) ClaimNonce(_ context.Context, entry []byte) (bool, error) {
	v.db.mu.Lock()
	defer v.db.mu.Unlock()
	if v.db.err != nil {
		return false, v.db.err
	}
	if v.db.claimed[string(entry)] {
		return false, nil
	}
	v.db.claimed[string(entry)] = true
	return true, nil
}

// attachTestNonceStore attaches store for a fresh owner and detaches it at
// cleanup.
func attachTestNonceStore(t *testing.T, guard *aead.KeyNonceGuard, store aead.PersistentNonceStore) {
	t.Helper()
	owner := &Server{}
	attachAEADNonceStore(guard, owner, store)
	t.Cleanup(func() { detachAEADNonceStoreOf(guard, owner) })
}

// TestAEADNonceGuard_TwoAttachmentsToOneDatabaseClaimFreshPairs proves two
// servers attached over one nonce database still claim a fresh pair.
func TestAEADNonceGuard_TwoAttachmentsToOneDatabaseClaimFreshPairs(t *testing.T) {
	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)
	db := &nonceDB{claimed: map[string]bool{}}
	attachTestNonceStore(t, guard, nonceDBView{db: db})
	attachTestNonceStore(t, guard, nonceDBView{db: db})

	key := []byte("aeadnonce-one-database-key")
	nonce := []byte("aeadnonce-one-database-nonce")
	require.NoError(t, guard.UseContext(context.Background(), key, nonce), "a fresh pair is refused")
	guard.Reset()
	assert.ErrorIs(t, guard.UseContext(context.Background(), key, nonce), aead.ErrNonceReuse)
}

// TestAEADNonceGuard_ClaimsDoNotDependOnAnEarlierServersDatastore proves an
// encryption claims through the store attached last, not through the
// datastore of every server attached before it.
func TestAEADNonceGuard_ClaimsDoNotDependOnAnEarlierServersDatastore(t *testing.T) {
	guard, err := aead.SharedAEADNonceGuard()
	require.NoError(t, err)
	unavailable := &nonceDB{claimed: map[string]bool{}, err: errors.New("datastore unavailable")}
	attachTestNonceStore(t, guard, nonceDBView{db: unavailable})
	attachTestNonceStore(t, guard, nonceDBView{db: &nonceDB{claimed: map[string]bool{}}})

	key := []byte("aeadnonce-earlier-datastore-key")
	nonce := []byte("aeadnonce-earlier-datastore-nonce")
	assert.NoError(t, guard.UseContext(context.Background(), key, nonce))
}
