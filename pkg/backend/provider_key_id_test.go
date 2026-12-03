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

package backend

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProviderKeyID_RoundTrips(t *testing.T) {
	cases := []struct{ tenant, cn string }{
		{"", "release-signing"},
		{"tenant-a", "release-signing"},
		{"tenant-b", "release-signing"},
		{"acme.example", "a-b-c"},
		// A system key named like a tenant's key stays a system key.
		{"", "xkt-74656e616e742d61-release-signing"},
		{"", "xkt-zz-name"},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		id := ProviderKeyID(tc.tenant, tc.cn)
		assert.False(t, seen[id], "two keys share the provider ID %q", id)
		seen[id] = true
		tenant, cn := ParseProviderKeyID(id, ProviderOwnerTag(tc.tenant))
		assert.Equal(t, tc.tenant, tenant, id)
		assert.Equal(t, tc.cn, cn, id)
	}
}

// A key that predates the tenant encoding carries no owner mark: whatever
// its literal name, it stays a system key, and so does a key whose mark
// names another tenant.
func TestParseProviderKeyID_UnmarkedKeyIsSystem(t *testing.T) {
	id := ProviderKeyID("tenant-a", "release-signing")
	for _, owner := range []string{"", ProviderOwnerTag("tenant-b"), "tenant-a"} {
		tenant, cn := ParseProviderKeyID(id, owner)
		assert.Empty(t, tenant, "owner mark %q", owner)
		assert.Equal(t, id, cn, "owner mark %q", owner)
	}
	tenant, cn := ParseProviderKeyID(id, ProviderOwnerTag("tenant-a"))
	assert.Equal(t, "tenant-a", tenant)
	assert.Equal(t, "release-signing", cn)
	assert.True(t, ProviderKeyOwnedBy(id, ProviderOwnerTag("tenant-a"), "tenant-a"))
	assert.False(t, ProviderKeyOwnedBy(id, "", "tenant-a"), "an unmarked key is no tenant's")
}
