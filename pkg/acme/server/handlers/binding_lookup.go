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
	"encoding/base64"
	"errors"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
)

// errBindingNotFound is returned when no binding the caller may use exists for
// a key identifier: none is stored where the key identifier points, or the
// stored binding belongs to another tenant than the key identifier names.
var errBindingNotFound = errors.New("handlers: external account binding not found")

// bindingLookup is the one way the ACME server reads and writes an external
// account binding by its key identifier; new-account, challenge, finalize and
// endorse all use it.
//
//   - A key identifier "<tenant>:<random>" reads that tenant's store only, and
//     the binding found there must name that tenant.
//   - A key identifier without a tenant prefix reads the shared store, and a
//     binding there that names a tenant is refused.
type bindingLookup struct {
	// factory is the ACME store. When nil, shared holds the only store.
	factory storage.Factory
	// shared is the shared binding store, used when factory is nil.
	shared qrdbsdk.GenericDAO[*entities.ExternalAccountBinding]
}

// newBindingLookup returns the binding lookup over an ACME store. Tenant
// bindings are found only when factory is a storage.TenantAwareFactory.
func newBindingLookup(factory storage.Factory) *bindingLookup {
	return &bindingLookup{factory: factory}
}

// sharedBindingLookup returns a lookup over the shared binding store alone:
// every tenant key identifier is not found.
func sharedBindingLookup(dao qrdbsdk.GenericDAO[*entities.ExternalAccountBinding]) *bindingLookup {
	return &bindingLookup{shared: dao}
}

// storeFor returns the binding store a key identifier names and the tenant
// that store belongs to ("" for the shared store). It returns
// errBindingNotFound when the key identifier names a tenant this lookup has
// no store for.
func (l *bindingLookup) storeFor(kid string) (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], string, error) {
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
		return nil, "", errBindingNotFound
	}
	tenantAware, ok := l.factory.(storage.TenantAwareFactory)
	if !ok {
		return nil, "", errBindingNotFound
	}
	tenantFactory, err := tenantAware.ForTenant(tenantID)
	if err != nil {
		// An ID no tenant store accepts names no binding. Any other error
		// is the store's (unavailable, say) and is returned as it is: a
		// binding that cannot be checked is never read as one that is not
		// there.
		var invalid qrdbsdk.DAOInvalidConfigError
		if errors.As(err, &invalid) {
			return nil, "", errBindingNotFound
		}
		return nil, "", err
	}
	dao, err := tenantFactory.ExternalAccountBindingDAO()
	return dao, tenantID, err
}

// get returns the binding a key identifier names. It returns
// errBindingNotFound when there is none the key identifier may use; any other
// error is a storage failure.
func (l *bindingLookup) get(ctx context.Context, kid string) (*entities.ExternalAccountBinding, error) {
	dao, tenantID, err := l.storeFor(kid)
	if err != nil {
		return nil, err
	}
	binding, err := dao.Get(ctx, entities.StringToEntityID(kid))
	if err != nil {
		if qrdbsdk.IsDAONotFound(err) {
			return nil, errBindingNotFound
		}
		return nil, err
	}
	if binding == nil || binding.TenantID != tenantID {
		return nil, errBindingNotFound
	}
	return binding, nil
}

// macKey returns the MAC key of a binding get returned. A binding whose key
// cannot be opened, or that has none, is refused: an empty key would let
// anyone compute the MAC.
func (l *bindingLookup) macKey(ctx context.Context, binding *entities.ExternalAccountBinding) ([]byte, error) {
	encoded := binding.MACKey
	if encoded == "" {
		dao, _, err := l.storeFor(binding.ID)
		if err != nil {
			return nil, caerrors.StorageFailureError("failed to open binding store: %v", err)
		}
		opener, ok := dao.(storage.BindingKeyOpener)
		if !ok {
			return nil, caerrors.StorageFailureError("binding store cannot open MAC keys")
		}
		if encoded, err = opener.OpenMACKey(ctx, binding); err != nil {
			return nil, caerrors.StorageFailureError("failed to open MAC key: %v", err)
		}
	}
	key, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, caerrors.MalformedError("failed to decode MAC key: %v", err)
	}
	if len(key) == 0 {
		return nil, caerrors.VerificationFailureError("external account binding has no MAC key")
	}
	return key, nil
}

// compareAndSwap writes next to the store its key identifier names only
// while that store still holds expected, reporting whether it did. The
// compare and the write are one store operation, so services on other
// nodes sharing the store cannot both move one binding.
func (l *bindingLookup) compareAndSwap(ctx context.Context, expected, next *entities.ExternalAccountBinding) (bool, error) {
	dao, _, err := l.storeFor(next.ID)
	if err != nil {
		return false, err
	}
	return dao.CompareAndSwap(ctx, expected, next)
}
