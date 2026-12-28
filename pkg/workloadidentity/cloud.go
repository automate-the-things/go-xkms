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

package workloadidentity

import (
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

// KindCloud is the kind of a cloud account's identity. It names no user and
// no service: spiffe.ParseID does not take it for a tenant principal, so the
// certificate of a cloud account logs in to nothing here.
const KindCloud = "cloud"

// CloudAccountID is the identity a tenant presents to a cloud provider for
// one of its cloud accounts: spiffe://<tenant>/cloud/<account>. It names no
// node.
func CloudAccountID(tenant, account string) (spiffe.WorkloadID, error) {
	td, err := spiffe.ParseTrustDomain(tenant)
	if err != nil {
		return spiffe.WorkloadID{}, fmt.Errorf("workloadidentity: tenant of cloud account %q: %w", account, err)
	}
	id, err := td.ID(KindCloud, account)
	if err != nil {
		return spiffe.WorkloadID{}, fmt.Errorf("workloadidentity: cloud account %q of tenant %q: %w", account, tenant, err)
	}
	return id, nil
}
