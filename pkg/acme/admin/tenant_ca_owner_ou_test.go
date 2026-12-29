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

//go:build codec_json
// +build codec_json

// issueTenantCAPaths lives in certpolicy_test.go, which is gated on
// codec_json; this file carries the same tag.
package admin

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestTenantCAs_SubjectCarriesTenantOU asserts that the tenant root and
// intermediate CAs the admin service creates name their tenant as
// Subject.OrganizationalUnit[0], the owner OU the canonical issuer requires
// of every tenant certificate.
func TestTenantCAs_SubjectCarriesTenantOU(t *testing.T) {
	certs := issueTenantCAPaths(t)
	for _, name := range []string{"tenant_root", "tenant_intermediate"} {
		cert := certs[name]
		require.NotNil(t, cert, "path %s produced no certificate", name)
		require.NotEmpty(t, cert.Subject.OrganizationalUnit, "path %s has no OU", name)
		require.Equal(t, "tenant-a", cert.Subject.OrganizationalUnit[0], "path %s", name)
		require.Equal(t, []string{"tenant-a"}, cert.Subject.Organization, "path %s", name)
	}
}
