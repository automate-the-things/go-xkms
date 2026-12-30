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

package appraisal

import (
	"context"
	"crypto/x509"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/internal/withdrawals"
)

// The tenant's revoked TPM endorsement intermediates reach an appraisal
// built on this Appraiser's anchors (the vTPM appraisal) the way the
// platform withdrawals do, through the internal withdrawals package: the
// host EK it accepts is refused there by the same current revocation
// decision the root class applies here.
func init() {
	withdrawals.RegisterTenantEndorsements(func(ctx context.Context, appraiser any, tenant string) ([]*x509.Certificate, error) {
		a, ok := appraiser.(*Appraiser)
		if !ok || a == nil {
			return nil, fmt.Errorf("withdrawals: %T is no appraisal appraiser", appraiser)
		}
		return a.revokedTenantEndorsementIntermediates(ctx, tenant)
	})
}

// revokedTenantEndorsementIntermediates resolves the tenant's revoked TPM
// endorsement intermediates afresh, without nil entries. With no resolver
// installed a tenant has none.
func (a *Appraiser) revokedTenantEndorsementIntermediates(ctx context.Context, tenant string) ([]*x509.Certificate, error) {
	if a.tenantEndorsementIntermediates == nil {
		return nil, nil
	}
	_, revoked, err := a.tenantEndorsementIntermediates(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("resolve the tenant's endorsement intermediates: %w", err)
	}
	return withoutNil(revoked), nil
}
