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
// is no evidence and the query fails with ErrCustodyUndisclosed, never
// non-exportable.
//
// Those attributes are API restrictions a software token sets as well, and
// PKCS#11 states nothing about the selected key's hardware residency:
// CKF_HW in a mechanism's CK_MECHANISM_INFO is a property of the slot and
// mechanism, with no key handle (a module can generate and keep an EC key
// in software while offloading ECDH to a device, and the same flag would
// vouch for an RSA key), and CKF_HW_SLOT (PKCS#11 3.2) only says the slot is
// a physical device. Without evidence tied to the key's generation and
// hardware residency every key is reported in software (#3216). The report's
// locality is unknown, since a module may reach a network HSM, and its module
// identity is empty: the token's CK_TOKEN_INFO is not read.
func (b *Backend) KeyCustody(ctx context.Context, attrs *types.KeyAttributes) (types.KeyCustodyReport, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return types.KeyCustodyReport{}, &errs.Wrapped{Msg: "pkcs11: key custody cancelled", Err: err}
		}
	}
	if attrs == nil {
		return types.KeyCustodyReport{}, ErrInvalidKeyAttributes
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pool == nil {
		return types.KeyCustodyReport{}, ErrNotInitialized
	}
	if err := b.ensureP11Context(); err != nil {
		return types.KeyCustodyReport{}, err
	}

	id, err := b.resolveKeyID(attrs)
	if err != nil {
		return types.KeyCustodyReport{}, err
	}

	var exportability types.KeyExportability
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
		exportability, err = b.objectExportability(session, handles[0])
		return err
	})
	if err != nil {
		return types.KeyCustodyReport{}, err
	}
	return reportWithoutHardwareEvidence(exportability), nil
}

// reportWithoutHardwareEvidence is the report of a key object on a token that
// gives no evidence tied to the key of its hardware residency (PKCS#11 has
// none): the key is held, as far as anything shows, in software.
func reportWithoutHardwareEvidence(exportability types.KeyExportability) types.KeyCustodyReport {
	return types.KeyCustodyReport{
		StorageClass:  types.StorageSoftware,
		Locality:      types.KeyLocalityUnknown,
		Exportability: exportability,
	}
}

// objectExportability reads the custody attributes of one private key object.
// Each attribute must be disclosed as a one-byte CK_BBOOL.
func (b *Backend) objectExportability(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) (types.KeyExportability, error) {
	template := make([]*pkcs11.Attribute, 0, len(custodyAttributes))
	for _, a := range custodyAttributes {
		template = append(template, pkcs11.NewAttribute(a, nil))
	}
	values, err := b.p11ctx.GetAttributeValue(session, handle, template)
	if err != nil {
		if isCKR(err, pkcs11.CKR_ATTRIBUTE_TYPE_INVALID) || isCKR(err, pkcs11.CKR_ATTRIBUTE_SENSITIVE) {
			return types.KeyExportabilityUnknown, &errs.Detail{Err: ErrCustodyUndisclosed, Detail: err.Error()}
		}
		return types.KeyExportabilityUnknown, &errs.Wrapped{Msg: "pkcs11: read key custody attributes", Err: err}
	}
	return exportabilityFromValues(values)
}

// exportabilityFromValues judges the CKA_EXTRACTABLE, CKA_SENSITIVE,
// CKA_NEVER_EXTRACTABLE and CKA_ALWAYS_SENSITIVE values a token returned.
func exportabilityFromValues(values []*pkcs11.Attribute) (types.KeyExportability, error) {
	flags := make(map[uint]bool, len(custodyAttributes))
	for _, v := range values {
		if v == nil || len(v.Value) != 1 {
			continue
		}
		flags[v.Type] = v.Value[0] != 0
	}
	for _, a := range custodyAttributes {
		if _, ok := flags[a]; !ok {
			return types.KeyExportabilityUnknown, &errs.Detail{Err: ErrCustodyUndisclosed, Detail: fmt.Sprintf("attribute 0x%08x not disclosed", a)}
		}
	}
	if flags[pkcs11.CKA_EXTRACTABLE] || !flags[pkcs11.CKA_SENSITIVE] || !flags[pkcs11.CKA_NEVER_EXTRACTABLE] || !flags[pkcs11.CKA_ALWAYS_SENSITIVE] {
		return types.KeyExportable, nil
	}
	return types.KeyNonExportable, nil
}
