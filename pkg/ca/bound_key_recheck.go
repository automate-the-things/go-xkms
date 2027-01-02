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

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

type listedKeyCheck struct{}

// withListedKeyCheck returns a context whose issuance repeats the whole check
// of the bound key after the signature, the owner's listing included.
func withListedKeyCheck(ctx context.Context) context.Context {
	return context.WithValue(ctx, listedKeyCheck{}, true)
}

// recheckBoundKey checks, once the certificate for csr is signed, that attrs
// still names its key. SignPublisherCSR has the owner's listing read again and
// the key it lists opened again (checkKMSResidency): the key attrs opens can
// still be the old one when the listing names another owner or another key.
// Every other issuance compares the key attrs opens (checkBoundKey).
func (ca *CA) recheckBoundKey(ctx context.Context, csr *x509.CertificateRequest, attrs *types.KeyAttributes) error {
	if listed, _ := ctx.Value(listedKeyCheck{}).(bool); listed {
		return ca.checkKMSResidency(ctx, csr, *attrs)
	}
	return ca.checkBoundKey(ctx, csr, attrs)
}
