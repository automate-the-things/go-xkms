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

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// packageSealingKey resolves the key a package-level seal or unseal on b
// uses, the way XKMSService.Seal/Unseal resolve theirs: the key attrs
// names, else the backend's default sealing key (created on a seal when
// absent). A TPM2 sealed object is not a managed key: it resolves to nil
// and the call goes to the backend as given.
func (s *XKMSService) packageSealingKey(ctx context.Context, b Backend, backendName string, attrs *types.KeyAttributes, create bool) (*versionedKey, error) {
	if isTPM2Backend(b) {
		return nil, nil
	}
	if attrs != nil && attrs.CN != "" {
		return s.resolveKey(ctx, b, backendName, attrs.CN)
	}
	k, _, err := s.sealingKey(ctx, b, backendName, "", "", "", create)
	return k, err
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
	// A package-level seal is an in-process use, as every package helper's.
	ctx = auth.WithLocalCaller(ctx)
	var attrs *types.KeyAttributes
	if opts != nil {
		attrs = opts.KeyAttributes
	}
	k, err := s.packageSealingKey(ctx, b, backendName, attrs, true)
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
	// A package-level unseal is an in-process use, as every package helper's.
	ctx = auth.WithLocalCaller(ctx)
	var attrs *types.KeyAttributes
	if opts != nil {
		attrs = opts.KeyAttributes
	}
	k, err := s.packageSealingKey(ctx, b, backendName, attrs, false)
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
