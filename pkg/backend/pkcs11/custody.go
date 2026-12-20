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

//go:build pkcs11

package pkcs11

import (
	"context"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/miekg/pkcs11"
)

// ErrCustodyUndisclosed is returned by KeyCustody when the token does not
// disclose the extractability of a key object, or when attrs names no
// single private key object.
var ErrCustodyUndisclosed = errors.New("pkcs11: key custody not disclosed by the token")

// custodyAttributes are the CK_BBOOL attributes KeyCustody reads, in one
// C_GetAttributeValue call.
var custodyAttributes = []uint{pkcs11.CKA_EXTRACTABLE, pkcs11.CKA_SENSITIVE, pkcs11.CKA_NEVER_EXTRACTABLE, pkcs11.CKA_ALWAYS_SENSITIVE}

var _ types.KeyCustodyReporter = (*Backend)(nil)

// KeyCustody reports the custody of the private key attrs names, read from
// the key object DeriveKeyECDH and DeleteKey use, on the token of the
// backend's session pool all three run on: the object is found by
// the CKA_ID resolveKeyID returns (the PIV slot's, the configured slot's or
// the one derived from the name and algorithm), and attrs must name exactly
// one private key object.
//
// The key is non-exportable only when the token states all of
// CKA_EXTRACTABLE false, CKA_SENSITIVE true, CKA_NEVER_EXTRACTABLE true and
// CKA_ALWAYS_SENSITIVE true: the value cannot be wrapped out, cannot be
// read, and never could be (CKA_SENSITIVE can be turned on after the value
// was read in plain form; CKA_ALWAYS_SENSITIVE records that it never was
// off, as CKA_NEVER_EXTRACTABLE does for CKA_EXTRACTABLE). An
// attribute the token does not disclose (unsupported, sensitive, or empty)
// is no evidence and the answer is KeyCustodyUnknown with
// ErrCustodyUndisclosed, never non-exportable.
//
// Those attributes are API restrictions a software token sets as well, so a
// sealed key is KeyCustodyNonExportable only when the module states that
// the device performs CKM_ECDH1_DERIVE, the mechanism DeriveKeyECDH uses
// with the key (CKF_HW in its CK_MECHANISM_INFO). Without that statement
// the key is KeyCustodySoftwareNonExportable (SoftHSM's), also on a slot
// flagged CKF_HW_SLOT: PKCS#11 3.2 defines that flag as a physical slot,
// not as evidence the key is protected in hardware.
func (b *Backend) KeyCustody(ctx context.Context, attrs *types.KeyAttributes) (types.KeyCustody, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return types.KeyCustodyUnknown, &errs.Wrapped{Msg: "pkcs11: key custody cancelled", Err: err}
		}
	}
	if attrs == nil {
		return types.KeyCustodyUnknown, ErrInvalidKeyAttributes
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pool == nil {
		return types.KeyCustodyUnknown, ErrNotInitialized
	}
	if err := b.ensureP11Context(); err != nil {
		return types.KeyCustodyUnknown, err
	}

	id, err := b.resolveKeyID(attrs)
	if err != nil {
		return types.KeyCustodyUnknown, err
	}

	custody := types.KeyCustodyUnknown
	err = b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		handles, err := b.findObjectsByClassAndID(session, pkcs11.CKO_PRIVATE_KEY, id)
		if err != nil {
			return err
		}
		switch len(handles) {
		case 0:
			return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
		case 1:
		default:
			return &errs.Detail{Err: ErrCustodyUndisclosed, Detail: fmt.Sprintf("%d private key objects share the key's CKA_ID", len(handles))}
		}
		custody, err = b.objectCustody(session, handles[0])
		return err
	})
	if err != nil {
		return types.KeyCustodyUnknown, err
	}
	if custody != types.KeyCustodyNonExportable {
		return custody, nil
	}
	info, err := b.p11ctx.GetMechanismInfo(b.pool.SlotID(), []*pkcs11.Mechanism{pkcs11.NewMechanism(CKM_ECDH1_DERIVE, nil)})
	if err != nil {
		if isCKR(err, pkcs11.CKR_MECHANISM_INVALID) {
			// The token states nothing about ECDH in the device: no
			// evidence of hardware.
			return custodyOnSlot(custody, 0), nil
		}
		return types.KeyCustodyUnknown, &errs.Wrapped{Msg: "pkcs11: read ECDH mechanism info for key custody", Err: err}
	}
	return custodyOnSlot(custody, info.Flags), nil
}

// custodyOnSlot judges a key object's custody on a token whose
// CK_MECHANISM_INFO flags for CKM_ECDH1_DERIVE are mechFlags. The four
// object attributes are token API restrictions a software token (SoftHSM)
// sets too: a sealed key is non-exportable in hardware only when the module
// states the device performs the key's mechanism (CKF_HW), and
// KeyCustodySoftwareNonExportable otherwise. CKF_HW_SLOT, a CK_SLOT_INFO
// flag that only says the slot is a physical device, is no evidence here
// and is never read.
func custodyOnSlot(custody types.KeyCustody, mechFlags uint) types.KeyCustody {
	if custody == types.KeyCustodyNonExportable && mechFlags&pkcs11.CKF_HW == 0 {
		return types.KeyCustodySoftwareNonExportable
	}
	return custody
}

// objectCustody reads the custody attributes of one private key object.
// Each attribute must be disclosed as a one-byte CK_BBOOL.
func (b *Backend) objectCustody(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) (types.KeyCustody, error) {
	template := make([]*pkcs11.Attribute, 0, len(custodyAttributes))
	for _, a := range custodyAttributes {
		template = append(template, pkcs11.NewAttribute(a, nil))
	}
	values, err := b.p11ctx.GetAttributeValue(session, handle, template)
	if err != nil {
		if isCKR(err, pkcs11.CKR_ATTRIBUTE_TYPE_INVALID) || isCKR(err, pkcs11.CKR_ATTRIBUTE_SENSITIVE) {
			return types.KeyCustodyUnknown, &errs.Detail{Err: ErrCustodyUndisclosed, Detail: err.Error()}
		}
		return types.KeyCustodyUnknown, &errs.Wrapped{Msg: "pkcs11: read key custody attributes", Err: err}
	}
	return custodyFromValues(values)
}

// custodyFromValues judges the CKA_EXTRACTABLE, CKA_SENSITIVE,
// CKA_NEVER_EXTRACTABLE and CKA_ALWAYS_SENSITIVE values a token returned.
func custodyFromValues(values []*pkcs11.Attribute) (types.KeyCustody, error) {
	flags := make(map[uint]bool, len(custodyAttributes))
	for _, v := range values {
		if v == nil || len(v.Value) != 1 {
			continue
		}
		flags[v.Type] = v.Value[0] != 0
	}
	for _, a := range custodyAttributes {
		if _, ok := flags[a]; !ok {
			return types.KeyCustodyUnknown, &errs.Detail{Err: ErrCustodyUndisclosed, Detail: fmt.Sprintf("attribute 0x%08x not disclosed", a)}
		}
	}
	if flags[pkcs11.CKA_EXTRACTABLE] || !flags[pkcs11.CKA_SENSITIVE] || !flags[pkcs11.CKA_NEVER_EXTRACTABLE] || !flags[pkcs11.CKA_ALWAYS_SENSITIVE] {
		return types.KeyCustodyExportable, nil
	}
	return types.KeyCustodyNonExportable, nil
}
