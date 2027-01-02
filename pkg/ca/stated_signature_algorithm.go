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

package ca

import (
	"context"
	"crypto/x509"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// checkConfiguredSignatureAlgorithms applies checkStatedSignatureAlgorithm to
// every CA whose key this node holds.
func (ca *CA) checkConfiguredSignatureAlgorithms(ctx context.Context) error {
	for i := range ca.config.Identity {
		identity := &ca.config.Identity[i]
		if identity.IsOfflineRoot() {
			continue
		}
		if err := ca.checkStatedSignatureAlgorithm(ctx, identity); err != nil {
			return err
		}
	}
	return nil
}

// checkStatedSignatureAlgorithm refuses with ErrInvalidConfig a signature
// algorithm named for identity that its key cannot sign with, as the key's
// backend states it: a listing names the one scheme a key is fixed to, or
// types.UnsupportedSignatureAlgorithm for a key that signs with none the CA
// can name. The key must exist, so this runs once it is made or found, before
// the CA is ready.
//
// A backend that states nothing is not refused: it lists no scheme for a key
// that signs with the one its caller asks for, and a listing that fails or
// does not name the key says nothing either. DefaultKeyConfig's algorithm on a
// key of another family passes; the CA signs with the one that fits
// (issuerSignatureAlgorithm).
func (ca *CA) checkStatedSignatureAlgorithm(ctx context.Context, identity *Identity) error {
	if len(identity.Keys) == 0 || identity.Keys[0] == nil || identity.Keys[0].SignatureAlgorithm == "" {
		return nil
	}
	algo, err := identity.GetSignatureAlgorithm()
	if err != nil {
		return err
	}
	attrs, owned, err := ca.openCAKeyAttributes(ctx, identity)
	if err != nil {
		return err
	}
	defer owned.clear()
	if inheritedMisfit(algo, attrs.KeyAlgorithm) {
		return nil
	}
	backend, err := ca.resolveCAKeyBackend(attrs)
	if err != nil {
		return err
	}
	// The entries a failed listing returns beside its error still stand.
	keys, _ := backend.ListKeys(ctx)
	refused := x509.UnknownSignatureAlgorithm
	for _, key := range keys {
		if !listsCAKey(key, attrs) {
			continue
		}
		if key.SignatureAlgorithm == x509.UnknownSignatureAlgorithm || key.SignatureAlgorithm == algo {
			return nil
		}
		refused = key.SignatureAlgorithm
	}
	switch refused {
	case x509.UnknownSignatureAlgorithm:
		return nil
	case types.UnsupportedSignatureAlgorithm:
		return &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf(
			"signature algorithm %s of CA identity %q: its backend states no algorithm the key signs with", algo, attrs.CN)}
	default:
		return &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf(
			"signature algorithm %s of CA identity %q: its key signs with %s only", algo, attrs.CN, refused)}
	}
}

// listsCAKey reports whether the listing entry key is the CA key attrs names.
func listsCAKey(key, attrs *types.KeyAttributes) bool {
	return key != nil && key.CN == attrs.CN &&
		(key.StoreType == "" || key.StoreType == attrs.StoreType) &&
		(key.KeyAlgorithm == x509.UnknownPublicKeyAlgorithm || key.KeyAlgorithm == attrs.KeyAlgorithm) &&
		scope.TenantName(key.TenantID) == scope.TenantName(attrs.TenantID)
}
