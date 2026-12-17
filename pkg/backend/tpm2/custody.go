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

package tpm2

import (
	"context"
	"errors"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var _ types.KeyCustodyReporter = (*Backend)(nil)

// KeyCustody reports the custody of the key attrs names, read from the TPM
// object DeriveKeyECDH and DeleteKey use: the key is loaded from its blobs
// in the scope of attrs.TenantID, under the same parent, exactly as
// TPM2_ECDH_ZGen loads it, and its public area is read back from the TPM
// with TPM2_ReadPublic, so the attributes judged are the ones the TPM holds
// for that object and not a stored copy.
//
// The key is non-exportable only when its object attributes carry both
// fixedTPM (the object can never be duplicated out of this TPM) and
// sensitiveDataOrigin (the TPM generated the sensitive area, so it never
// existed outside). Any other object is KeyCustodyExportable: an imported
// or duplicable key had a copy outside the TPM. A backend on the TPM
// simulator (Config.UseSimulator) holds the key in software and answers
// KeyCustodySoftwareNonExportable for a sealed key.
func (b *Backend) KeyCustody(ctx context.Context, attrs *types.KeyAttributes) (_ types.KeyCustody, err error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return types.KeyCustodyUnknown, &errs.Wrapped{Msg: "tpm2: key custody cancelled", Err: err}
		}
	}
	if attrs == nil {
		return types.KeyCustodyUnknown, ErrInvalidKeyAttributes
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return types.KeyCustodyUnknown, ErrNotInitialized
	}
	if handle := persistentHandle(attrs); handle != 0 {
		return b.persistentCustody(attrs, handle)
	}

	scope, err := b.scope(ctx, attrs.TenantID)
	if err != nil {
		return types.KeyCustodyUnknown, err
	}
	defer func() { err = errors.Join(err, scope.close()) }()

	// DeriveKeyECDH sets the store type and binds the parent on the
	// caller's attributes; the custody query resolves the same object on a
	// copy, leaving the caller's attributes as they were.
	call := *attrs
	call.StoreType = types.StoreTPM2
	bound := scope.bind(&call)

	loaded, err := scope.tpm.LoadKeyPair(bound, nil, scope.keys)
	if err != nil {
		return types.KeyCustodyUnknown, &errs.Wrapped{Msg: "tpm2: load key for custody", Err: err}
	}
	defer scope.tpm.Flush(loaded.ObjectHandle)

	_, pub, err := scope.tpm.ReadHandle(loaded.ObjectHandle)
	if err != nil {
		return types.KeyCustodyUnknown, &errs.Wrapped{Msg: "tpm2: read key public area for custody", Err: err}
	}
	return objectCustody(pub.ObjectAttributes, b.config != nil && b.config.UseSimulator), nil
}

// objectCustody judges a TPM object's custody from its attributes; a sealed
// object on a simulated TPM is held in software.
func objectCustody(a tpm2.TPMAObject, simulated bool) types.KeyCustody {
	if !a.FixedTPM || !a.SensitiveDataOrigin {
		return types.KeyCustodyExportable
	}
	if simulated {
		return types.KeyCustodySoftwareNonExportable
	}
	return types.KeyCustodyNonExportable
}
