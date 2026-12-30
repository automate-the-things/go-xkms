//go:build codec_json

// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package handlers

import (
	"context"
	"net/http"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// unavailableTenantStores is a tenant-aware ACME store whose tenant stores
// cannot be opened, as when the database is down.
type unavailableTenantStores struct {
	*objstore.TenantAwareFactory
}

func (unavailableTenantStores) ForTenant(string) (storage.Factory, error) {
	return nil, &dao.DatabaseUnavailableError{}
}

// unavailableBindingStore cannot open its binding store at all.
type unavailableBindingStore struct {
	storage.Factory
}

func (unavailableBindingStore) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return nil, &dao.DatabaseUnavailableError{}
}

// A supplied binding is never dropped because the binding store does not
// open, even where a binding is optional: no unbound account is saved.
func TestNewAccount_UnopenedBindingStoreSavesNoAccount(t *testing.T) {
	for _, required := range []bool{true, false} {
		f := newTenantScopeFixture(t)
		f.service.externalAccountRequired = required
		f.service.storageFactory = unavailableBindingStore{f.factory}
		kid := entities.TenantBindingKeyID("tenant-a", "unopened")
		_, macKey := newScopeBinding(t, kid, "tenant-a")

		resp := f.newAccountWithBinding(t, kid, macKey)
		assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)

		accounts, err := f.factory.AccountDAO()
		require.NoError(t, err)
		n, err := accounts.Count(context.Background())
		require.NoError(t, err)
		require.Zero(t, n, "required=%v: an account was saved without its binding checked", required)
	}
}

// A tenant binding whose store cannot be opened is never read as a binding
// that is not there: new-account fails with a server error the client may
// retry, and no account is saved, whether the binding is required or only
// supplied.
func TestNewAccount_UnavailableBindingStoreSavesNoAccount(t *testing.T) {
	for _, required := range []bool{true, false} {
		f := newTenantScopeFixture(t)
		f.service.externalAccountRequired = required
		f.service.storageFactory = unavailableTenantStores{f.factory}
		kid := entities.TenantBindingKeyID("tenant-a", "down")
		_, macKey := newScopeBinding(t, kid, "tenant-a")

		resp := f.newAccountWithBinding(t, kid, macKey)
		assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)

		accounts, err := f.factory.AccountDAO()
		require.NoError(t, err)
		n := 0
		require.NoError(t, accounts.ForEachPage(context.Background(), qrdbsdk.PageQuery{PageSize: 10}, func(p qrdbsdk.PageResult[*entities.ACMEAccount]) error {
			n += len(p.Entities)
			return nil
		}))
		require.Zero(t, n, "required=%v: an account was saved without its binding checked", required)
	}
}
