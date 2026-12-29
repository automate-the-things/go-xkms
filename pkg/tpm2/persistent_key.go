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
	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// IsMissingHandle reports whether err is the TPM's answer for a handle that
// holds no object (TPM_RC_HANDLE). Any other error says nothing about whether
// the handle is free.
func IsMissingHandle(err error) bool {
	return isMissingHandle(err)
}

// PersistKey makes the key pair attrs names, already created under its parent
// and saved in backend, persistent at handle in the owner hierarchy
// (TPM2_EvictControl, TCG TPM 2.0 Library Part 3, section 28.5). The key is
// loaded from its blobs, copied to the persistent handle and the transient
// copy flushed. A persistent key lives in the TPM's NV memory, so it outlives
// the key store its blobs were saved in.
//
// The owner hierarchy authorization is the parent's HierarchyAuth. The handle
// must be free: the TPM refuses TPM2_EvictControl onto an occupied handle with
// TPM_RC_NV_DEFINED, and PersistKey never evicts what is already there.
func (tpm *TPM2) PersistKey(
	attrs *types.KeyAttributes,
	backend store.KeyBackend,
	handle tpm2.TPMHandle) error {

	if attrs == nil {
		return ErrInvalidKeyAttributes
	}

	hierarchyAuth := ownerAuth(attrs)
	attrs, end, err := tpm.lockForKey(attrs)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to load key for persistence", Err: err}
	}
	defer end()

	// CreateECDSA/CreateRSA flush the transient object once its blobs are
	// saved, so the key is reloaded for TPM2_EvictControl.
	loaded, err := tpm.loadKeyPairLocked(attrs, nil, backend)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to load key for persistence", Err: err}
	}
	defer tpm.flushSilent(loaded.ObjectHandle)

	if err := tpm.evictControl(tpm2.TPMRHOwner, hierarchyAuth, tpm2.NamedHandle{
		Handle: loaded.ObjectHandle,
		Name:   loaded.Name,
	}, handle); err != nil {
		return &errs.Wrapped{Msg: "failed to persist key", Err: err}
	}
	return nil
}

// EvictPersistentKey evicts the persistent key object names from the owner
// hierarchy (TPM2_EvictControl), authorized by the parent's HierarchyAuth.
func (tpm *TPM2) EvictPersistentKey(attrs *types.KeyAttributes, object tpm2.NamedHandle) error {
	if attrs == nil {
		return ErrInvalidKeyAttributes
	}
	hierarchyAuth := ownerAuth(attrs)
	defer tpm.lockSessions()()
	return tpm.evictControl(tpm2.TPMRHOwner, hierarchyAuth, object, object.Handle)
}

// ownerAuth is the owner hierarchy authorization of a key's parent.
func ownerAuth(attrs *types.KeyAttributes) []byte {
	if attrs.Parent != nil && attrs.Parent.TPMAttributes != nil &&
		attrs.Parent.TPMAttributes.HierarchyAuth != nil {
		return attrs.Parent.TPMAttributes.HierarchyAuth.Bytes()
	}
	return nil
}
