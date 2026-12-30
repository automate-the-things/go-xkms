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

// Package withdrawals hands the platform trust-root withdrawals and the
// tenant's revoked TPM endorsement intermediates an appraisal.Appraiser
// applies to an appraiser built on its anchors (the vTPM appraisal),
// without a public operation that enumerates them: the
// appraisal package registers its reader here, and only the attestation
// packages can import this one.
package withdrawals

import (
	"context"
	"crypto/x509"
	"errors"
)

// ErrNoReader is returned when no appraiser registered its reader.
var ErrNoReader = errors.New("withdrawals: no platform trust-root withdrawal reader registered")

var reader func(appraiser any) (map[string]struct{}, error)

// Register sets the reader of an appraiser's withdrawals. The appraisal
// package calls it once, at init.
func Register(read func(appraiser any) (map[string]struct{}, error)) {
	reader = read
}

// PlatformRoots returns the fingerprints of the certificates the platform
// trust-root store of appraiser holds in quarantine or has removed, read
// afresh on each call.
func PlatformRoots(appraiser any) (map[string]struct{}, error) {
	if reader == nil {
		return nil, ErrNoReader
	}
	return reader(appraiser)
}

var tenantReader func(ctx context.Context, appraiser any, tenant string) ([]*x509.Certificate, error)

// RegisterTenantEndorsements sets the reader of the TPM endorsement
// intermediates an appraiser's tenant records revoke. The appraisal package
// calls it once, at init.
func RegisterTenantEndorsements(read func(ctx context.Context, appraiser any, tenant string) ([]*x509.Certificate, error)) {
	tenantReader = read
}

// RevokedTenantEndorsementIntermediates returns the TPM endorsement
// intermediates the tenant's records revoke, as appraiser resolves them at
// this call: an EK one of them issued establishes nothing.
func RevokedTenantEndorsementIntermediates(ctx context.Context, appraiser any, tenant string) ([]*x509.Certificate, error) {
	if tenantReader == nil {
		return nil, ErrNoReader
	}
	return tenantReader(ctx, appraiser, tenant)
}
