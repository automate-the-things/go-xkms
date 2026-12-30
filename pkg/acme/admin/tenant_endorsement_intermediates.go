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

package admin

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// TenantEndorsementIntermediates returns the TPM endorsement intermediate
// CAs the tenant's record keeps, split by the current revocation decision:
// an active or pending-rotation intermediate is active, a revoked one is
// revoked. A tenant without a record has none. The attestation appraiser
// reads it at each appraisal, so an EK under a revoked intermediate loses
// its root class as soon as the record says so.
func (s *TenantAwareAdminService) TenantEndorsementIntermediates(ctx context.Context, tenantID string) (active, revoked []*x509.Certificate, err error) {
	if s == nil || s.tenantDAO == nil {
		return nil, nil, nil
	}
	tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if err != nil {
		if isNotFoundError(err) {
			return nil, nil, nil
		}
		return nil, nil, caerrors.StorageFailureError("admin: failed to load tenant record: %s", err)
	}
	return endorsementIntermediates(tenant)
}

// endorsementIntermediates parses the tenant's TPM endorsement intermediate
// certificates. A record whose certificate does not parse is an error: the
// appraiser must not take a revoked intermediate it cannot read as absent.
func endorsementIntermediates(tenant *entities.Tenant) (active, revoked []*x509.Certificate, err error) {
	if tenant == nil {
		return nil, nil, nil
	}
	for _, intCA := range tenant.IntermediateCAs {
		if intCA == nil || intCA.Purpose != entities.CAPurposeTPMEndorsement {
			continue
		}
		block, _ := pem.Decode([]byte(intCA.CertificatePEM))
		if block == nil {
			return nil, nil, fmt.Errorf("admin: tenant endorsement intermediate %q has no PEM certificate", intCA.ID)
		}
		cert, perr := x509.ParseCertificate(block.Bytes)
		if perr != nil {
			return nil, nil, fmt.Errorf("admin: tenant endorsement intermediate %q: %w", intCA.ID, perr)
		}
		switch intCA.Status {
		case entities.CAStatusRevoked:
			revoked = append(revoked, cert)
		case entities.CAStatusActive, entities.CAStatusPendingRotation:
			active = append(active, cert)
		}
	}
	return active, revoked, nil
}
