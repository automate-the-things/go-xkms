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

package deviceconfig

import (
	"crypto/x509/pkix"
)

// TenantOf returns the tenant of an enrolling device: the single OU of its
// subject, so a configuration is scoped to its tenant (subject OU). A subject
// with no OU, or an empty one, returns ErrTenantRequired; a subject with more
// than one OU returns ErrTenantAmbiguous.
func TenantOf(subject pkix.Name) (string, error) {
	switch len(subject.OrganizationalUnit) {
	case 0:
		return "", ErrTenantRequired
	case 1:
		if subject.OrganizationalUnit[0] == "" {
			return "", ErrTenantRequired
		}
		return subject.OrganizationalUnit[0], nil
	default:
		return "", ErrTenantAmbiguous
	}
}
