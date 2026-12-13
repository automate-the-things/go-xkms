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

package xkms

import (
	"context"
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// packageSealingKey resolves the key a package-level seal or unseal on b
// uses, the way XKMSService.Seal/Unseal resolve theirs, within the
// caller's tenant: the key attrs names (its name, type and algorithm),
// else the backend's existing default sealing key. A package seal never
// provisions a default sealing key; with no key named and none present it
// is refused before the backend is called. It returns the tenant view of b
// the key was resolved in: the backend operation runs in that same view.
// A TPM2 sealed object is not a managed key: it resolves to nil and the
// call goes to the backend as given.
func (s *XKMSService) packageSealingKey(ctx context.Context, b Backend, backendName string, attrs *types.KeyAttributes) (Backend, *versionedKey, error) {
	if isTPM2Backend(b) {
		return b, nil, nil
	}
	tenant, err := packageSealTenant(ctx, attrs)
	if err != nil {
		return nil, nil, err
	}
	view := b
	if tenant != "" {
		view = NewTenantScopedBackend(b, tenant)
	}
	if attrs != nil && attrs.CN != "" {
		k, err := s.resolveKeySelected(ctx, view, backendName, attrs.CN, recordTenant(tenant), kidSelector(attrs))
		return view, k, err
	}
	k, _, err := s.sealingKey(ctx, view, backendName, tenant, "", "", false)
	if errors.Is(err, ErrKeyNotFound) {
		return nil, nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "a package seal names its key in KeyAttributes or uses an existing default sealing key"}
	}
	return view, k, err
}

// packageSealTenant is the tenant a package-level seal's key is resolved
// in: the caller identity's tenant, or the tenant the key attributes name.
// Attributes naming a tenant other than the caller's are refused.
func packageSealTenant(ctx context.Context, attrs *types.KeyAttributes) (string, error) {
	caller := scopedTenantIDFromContext(ctx)
	if attrs == nil || attrs.TenantID == "" || scope.IsSystem(attrs.TenantID) {
		return caller, nil
	}
	if err := validateTenantAccess(attrs); err != nil {
		return "", err
	}
	if caller != "" && caller != attrs.TenantID {
		return "", &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "the key attributes name a tenant other than the caller's"}
	}
	return attrs.TenantID, nil
}

// withCallerPassword returns a copy of a resolved version's attributes that
// carries the caller's key password: the stored record never holds one, and
// the resolved record is shared, so it is never written to.
func withCallerPassword(resolved, caller *types.KeyAttributes) *types.KeyAttributes {
	a := *resolved
	if caller != nil && caller.Password != nil {
		a.Password = caller.Password
	}
	return &a
}

// sealWith is the package-level Seal on b: a keyed seal passes the same
// key gate as XKMSService.Seal, audited and charged before the backend
// call, and seals under the key's current version.
func (s *XKMSService) sealWith(ctx context.Context, b Backend, backendName string, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	var attrs *types.KeyAttributes
	if opts != nil {
		attrs = opts.KeyAttributes
	}
	b, k, err := s.packageSealingKey(ctx, b, backendName, attrs)
	// A package-level seal is an in-process use, as every package helper's.
	ctx = auth.WithLocalCaller(ctx)
	if err != nil {
		return nil, err
	}
	if k == nil {
		return b.Seal(ctx, data, opts)
	}
	if err := s.admitKey(ctx, k, keypolicy.OpEncrypt, uint64(len(data))); err != nil {
		return nil, err
	}
	cur, err := k.current()
	if err != nil {
		return nil, err
	}
	o := types.SealOptions{}
	if opts != nil {
		o = *opts
	}
	o.KeyAttributes = withCallerPassword(cur.attrs, attrs)
	sealed, err := b.Seal(ctx, data, &o)
	if err != nil {
		return nil, err
	}
	sealed.KeyVersion = cur.number
	return sealed, nil
}

// unsealWith is the package-level Unseal on b: a keyed unseal passes the
// same key gate as XKMSService.Unseal, trying the versions the blob allows
// and auditing the one that opened it.
func (s *XKMSService) unsealWith(ctx context.Context, b Backend, backendName string, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	if sealed == nil {
		return nil, ErrInvalidSealedData
	}
	var attrs *types.KeyAttributes
	if opts != nil {
		attrs = opts.KeyAttributes
	}
	b, k, err := s.packageSealingKey(ctx, b, backendName, attrs)
	// A package-level unseal is an in-process use, as every package helper's.
	ctx = auth.WithLocalCaller(ctx)
	if err != nil {
		return nil, err
	}
	if k == nil {
		return b.Unseal(ctx, sealed, opts)
	}
	var plaintext []byte
	err = s.admitKeyRun(ctx, k, keypolicy.OpDecrypt, keyUse{requested: sealed.KeyVersion, trial: true}, func() (string, error) {
		versions, err := k.trialVersions(sealed.KeyVersion)
		if err != nil {
			return "", err
		}
		opened, used, err := firstSuccess(versions, func(v keyVersion) ([]byte, error) {
			o := types.UnsealOptions{}
			if opts != nil {
				o = *opts
			}
			o.KeyAttributes = withCallerPassword(v.attrs, attrs)
			return b.Unseal(ctx, sealed, &o)
		})
		if err != nil {
			return "", err
		}
		plaintext = opened
		return keyVersionList(used), nil
	})
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

// backendNamed returns a registered backend match accepts and the name it
// is registered under, or nil and "".
func (s *XKMSService) backendNamed(match func(Backend) bool) (Backend, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for name, b := range s.backends {
		if match(b) {
			return b, name
		}
	}
	return nil, ""
}
