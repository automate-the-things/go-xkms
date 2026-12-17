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
	"errors"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
)

// ErrBindingNotFound is returned when no binding the caller may use exists for
// a key identifier: none is stored where the key identifier points, or the
// stored binding belongs to another tenant than the key identifier names.
var ErrBindingNotFound = errors.New("handlers: external account binding not found")

// BindingLookup is the one way the ACME server reads and writes an external
// account binding by its key identifier; new-account, challenge, finalize and
// endorse all use it.
//
//   - A key identifier "<tenant>:<random>" reads that tenant's store only, and
//     the binding found there must name that tenant.
//   - A key identifier without a tenant prefix reads the shared store, and a
//     binding there that names a tenant is refused.
type BindingLookup struct {
	// factory is the ACME store. When nil, shared holds the only store.
	factory storage.Factory
	// shared is the shared binding store, used when factory is nil.
	shared qrdbsdk.GenericDAO[*entities.ExternalAccountBinding]
}

// NewBindingLookup returns the binding lookup over an ACME store. Tenant
// bindings are found only when factory is a storage.TenantAwareFactory.
func NewBindingLookup(factory storage.Factory) *BindingLookup {
	return &BindingLookup{factory: factory}
}

// sharedBindingLookup returns a lookup over the shared binding store alone:
// every tenant key identifier is not found.
func sharedBindingLookup(dao qrdbsdk.GenericDAO[*entities.ExternalAccountBinding]) *BindingLookup {
	return &BindingLookup{shared: dao}
}

// storeFor returns the binding store a key identifier names and the tenant
// that store belongs to ("" for the shared store). It returns
// ErrBindingNotFound when the key identifier names a tenant this lookup has
// no store for.
func (l *BindingLookup) storeFor(kid string) (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], string, error) {
	tenantID, scoped := entities.BindingKeyIDTenant(kid)
	if !scoped {
		if l.factory == nil {
			if l.shared == nil {
				return nil, "", errors.New("handlers: no external account binding store")
			}
			return l.shared, "", nil
		}
		dao, err := l.factory.ExternalAccountBindingDAO()
		return dao, "", err
	}
	if tenantID == "" {
		return nil, "", ErrBindingNotFound
	}
	tenantAware, ok := l.factory.(storage.TenantAwareFactory)
	if !ok {
		return nil, "", ErrBindingNotFound
	}
	tenantFactory, err := tenantAware.ForTenant(tenantID)
	if err != nil {
		// An ID no tenant store accepts names no binding.
		return nil, "", ErrBindingNotFound
	}
	dao, err := tenantFactory.ExternalAccountBindingDAO()
	return dao, tenantID, err
}

// Get returns the binding a key identifier names. It returns
// ErrBindingNotFound when there is none the key identifier may use; any other
// error is a storage failure.
func (l *BindingLookup) Get(ctx context.Context, kid string) (*entities.ExternalAccountBinding, error) {
	dao, tenantID, err := l.storeFor(kid)
	if err != nil {
		return nil, err
	}
	binding, err := dao.Get(ctx, entities.StringToEntityID(kid))
	if err != nil {
		if qrdbsdk.IsDAONotFound(err) {
			return nil, ErrBindingNotFound
		}
		return nil, err
	}
	if binding == nil || binding.TenantID != tenantID {
		return nil, ErrBindingNotFound
	}
	return binding, nil
}

// Save writes a binding back to the store its key identifier names.
func (l *BindingLookup) Save(ctx context.Context, binding *entities.ExternalAccountBinding) error {
	dao, _, err := l.storeFor(binding.ID)
	if err != nil {
		return err
	}
	return dao.Save(ctx, binding)
}
