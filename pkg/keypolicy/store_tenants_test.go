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

package keypolicy

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestStoreTenants proves Tenants lists each tenant with a record once,
// sorted, with the system tenant as "".
func TestStoreTenants(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)

	got, err := s.Tenants(ctx)
	require.NoError(t, err)
	assert.Empty(t, got)

	for _, r := range []struct{ tenant, key string }{
		{"globex", "a"}, {"acme", "b"}, {"acme", "c"}, {"", "s"}, {SystemTenant, "t"},
	} {
		require.NoError(t, s.Put(ctx, r.tenant, Implicit(r.key, "software")))
	}
	got, err = s.Tenants(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"", "acme", "globex"}, got)
}
