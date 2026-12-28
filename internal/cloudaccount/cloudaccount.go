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

// Package cloudaccount builds the SPIFFE ID of a tenant's cloud account. It is
// apart from pkg/workloadidentity, which reaches the cloud key backends by way
// of pkg/ca: those backends take their credential from pkg/cloudidentity, so
// pkg/cloudidentity cannot import pkg/workloadidentity.
package cloudaccount

import (
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

// Kind is the first path segment of a cloud account's ID.
const Kind = "cloud"

// ID returns spiffe://<tenant>/cloud/<account>.
func ID(tenant, account string) (spiffe.WorkloadID, error) {
	td, err := spiffe.ParseTrustDomain(tenant)
	if err != nil {
		return spiffe.WorkloadID{}, fmt.Errorf("tenant of cloud account %q: %w", account, err)
	}
	id, err := td.ID(Kind, account)
	if err != nil {
		return spiffe.WorkloadID{}, fmt.Errorf("cloud account %q of tenant %q: %w", account, tenant, err)
	}
	return id, nil
}
