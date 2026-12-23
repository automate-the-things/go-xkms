//go:build codec_json

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/stretchr/testify/require"
)

// tenantScopeFixture is a RestService over a real tenant-aware ACME store,
// the store xkmsd runs with.
type tenantScopeFixture struct {
	service *RestService
	factory *objstore.TenantAwareFactory
}

func newTenantScopeFixture(t *testing.T) *tenantScopeFixture {
	t.Helper()
	service, _, cleanup := setupTestService(t)
	t.Cleanup(cleanup)

	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	factory, err := objstore.NewTenantAwareFactoryFromKVStore(kv, withTestBindingKeys(t))
	require.NoError(t, err)

	service.storageFactory = factory
	service.externalAccountRequired = true
	return &tenantScopeFixture{service: service, factory: factory}
}

// sharedEABDAO is the binding store outside every tenant.
func (f *tenantScopeFixture) sharedEABDAO(t *testing.T) qrdbsdk.GenericDAO[*entities.ExternalAccountBinding] {
	t.Helper()
	dao, err := f.factory.ExternalAccountBindingDAO()
	require.NoError(t, err)
	return dao
}

// tenantEABDAO is the binding store of one tenant.
func (f *tenantScopeFixture) tenantEABDAO(t *testing.T, tenantID string) qrdbsdk.GenericDAO[*entities.ExternalAccountBinding] {
	t.Helper()
	scoped, err := f.factory.ForTenant(tenantID)
	require.NoError(t, err)
	dao, err := scoped.ExternalAccountBindingDAO()
	require.NoError(t, err)
	return dao
}

// newScopeBinding returns an active binding with a fresh MAC key.
func newScopeBinding(t *testing.T, kid, tenantID string) (*entities.ExternalAccountBinding, []byte) {
	t.Helper()
	macKey := make([]byte, 32)
	_, err := rand.Read(macKey)
	require.NoError(t, err)
	expiresAt := time.Now().Add(time.Hour)
	return &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		TenantID:     tenantID,
		Purpose:      entities.EABPurposeAccountBinding,
		Status:       entities.EABStatusActive,
		CreatedAt:    time.Now(),
		ExpiresAt:    &expiresAt,
	}, macKey
}

// newAccountWithBinding posts a new-account request bound by kid and macKey.
func (f *tenantScopeFixture) newAccountWithBinding(t *testing.T, kid string, macKey []byte) *httptest.ResponseRecorder {
	t.Helper()
	key := generateTestKey(t)
	url := f.service.baseRESTURI + "/acme/new-account"
	eabJWS := createCoverageEABJWS(t, macKey, kid, url, &jose.JSONWebKey{Key: key.PublicKey})
	payload := NewAccountRequest{
		Contact:                []string{"mailto:tenant-scope@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}
	req := createJWSRequest(t, f.service, key, url, payload, false, 0)
	resp := httptest.NewRecorder()
	f.service.NewAccountHandler(resp, req)
	return resp
}

// TestNewAccount_TenantBindingReadFromThatTenantOnly: a new-account under a
// tenant reads its binding from that tenant's store, marks it used there,
// and finds no copy of it in another tenant's store or in the shared one.
func TestNewAccount_TenantBindingReadFromThatTenantOnly(t *testing.T) {
	ctx := context.Background()

	t.Run("binding in the tenant's store", func(t *testing.T) {
		f := newTenantScopeFixture(t)
		kid := entities.TenantBindingKeyID("tenant-a", "k1")
		binding, macKey := newScopeBinding(t, kid, "tenant-a")
		require.NoError(t, f.tenantEABDAO(t, "tenant-a").Save(ctx, binding))

		resp := f.newAccountWithBinding(t, kid, macKey)
		require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

		stored, err := f.tenantEABDAO(t, "tenant-a").Get(ctx, entities.StringToEntityID(kid))
		require.NoError(t, err)
		require.Equal(t, entities.EABStatusUsed, stored.Status)
		require.NotZero(t, stored.AccountID)

		account, err := f.sharedAccount(t, stored.AccountID)
		require.NoError(t, err)
		require.Equal(t, "tenant-a", account.TenantID)

		_, err = f.sharedEABDAO(t).Get(ctx, entities.StringToEntityID(kid))
		require.True(t, qrdbsdk.IsDAONotFound(err), "the binding must not be written to the shared store")
	})

	t.Run("same key ID in another tenant's store", func(t *testing.T) {
		f := newTenantScopeFixture(t)
		kid := entities.TenantBindingKeyID("tenant-a", "k2")
		binding, macKey := newScopeBinding(t, kid, "tenant-a")
		require.NoError(t, f.tenantEABDAO(t, "tenant-b").Save(ctx, binding))

		resp := f.newAccountWithBinding(t, kid, macKey)
		assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
	})

	t.Run("binding in the tenant's store that names another tenant", func(t *testing.T) {
		f := newTenantScopeFixture(t)
		kid := entities.TenantBindingKeyID("tenant-a", "k3")
		binding, macKey := newScopeBinding(t, kid, "tenant-b")
		require.NoError(t, f.tenantEABDAO(t, "tenant-a").Save(ctx, binding))

		resp := f.newAccountWithBinding(t, kid, macKey)
		assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
	})
}

// TestNewAccount_SharedBindingNotFoundForTenant: a binding in the shared
// store is never a tenant's binding, whether the key ID names the tenant or
// the shared binding itself names one.
func TestNewAccount_SharedBindingNotFoundForTenant(t *testing.T) {
	ctx := context.Background()

	t.Run("tenant key ID, binding in the shared store", func(t *testing.T) {
		f := newTenantScopeFixture(t)
		kid := entities.TenantBindingKeyID("tenant-a", "k4")
		binding, macKey := newScopeBinding(t, kid, "tenant-a")
		require.NoError(t, f.sharedEABDAO(t).Save(ctx, binding))

		resp := f.newAccountWithBinding(t, kid, macKey)
		assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
	})

	t.Run("shared key ID, shared binding naming a tenant", func(t *testing.T) {
		f := newTenantScopeFixture(t)
		binding, macKey := newScopeBinding(t, "k5", "tenant-a")
		require.NoError(t, f.sharedEABDAO(t).Save(ctx, binding))

		resp := f.newAccountWithBinding(t, "k5", macKey)
		assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
	})

	t.Run("shared key ID, shared binding without a tenant", func(t *testing.T) {
		f := newTenantScopeFixture(t)
		binding, macKey := newScopeBinding(t, "k6", "")
		require.NoError(t, f.sharedEABDAO(t).Save(ctx, binding))

		resp := f.newAccountWithBinding(t, "k6", macKey)
		require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	})
}

// sharedAccount reads an ACME account from the store new-account writes it to.
func (f *tenantScopeFixture) sharedAccount(t *testing.T, id uint64) (*entities.ACMEAccount, error) {
	t.Helper()
	dao, err := f.factory.AccountDAO()
	require.NoError(t, err)
	return dao.Get(context.Background(), id)
}
