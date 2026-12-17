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

package handlers

import (
	"context"
	"errors"
	"fmt"
)

// TenantStatusFunc reports whether a tenant is active in the authority that
// owns tenant status. A non-nil error means the status could not be read.
type TenantStatusFunc func(ctx context.Context, tenantID string) (active bool, err error)

// ErrTenantStatusUnavailable is returned when a tenant's authoritative status
// cannot be read: issuance for the tenant is refused, never let through.
var ErrTenantStatusUnavailable = errors.New("handlers: tenant status could not be read")

// checkTenantOperational refuses a tenant the authoritative status source
// does not report active (ErrTenantInactive) or cannot read
// (ErrTenantStatusUnavailable). An account with no tenant, or a service with
// no status source, passes.
func (s *RestService) checkTenantOperational(ctx context.Context, tenantID string) error {
	if tenantID == "" || s.tenantStatus == nil {
		return nil
	}
	active, err := s.tenantStatus(ctx, tenantID)
	if err != nil {
		s.logger.Error("Failed to read tenant status, refusing tenant-bound issuance",
			"error", err, "tenant_id", tenantID)
		return fmt.Errorf("%w: tenant %s: %w", ErrTenantStatusUnavailable, tenantID, err)
	}
	if !active {
		s.logger.Error("Tenant is not active, refusing tenant-bound issuance", "tenant_id", tenantID)
		return ErrTenantInactive
	}
	return nil
}
