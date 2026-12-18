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

package xkms

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TestTenantScopedBackend_GetKeyByID_KeepsProviderKeyType proves the
// tenant-scoped GetKeyByID returns the key the provider returns for the
// tenant's key, of the same concrete type, as the composite's by-ID path
// does for a system key: never a wrapped key (#3411).
func TestTenantScopedBackend_GetKeyByID_KeepsProviderKeyType(t *testing.T) {
	ctx := context.Background()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = base.Close() })
	scoped := NewTenantScopedBackend(base, "tenant-a")

	_, err = base.GenerateRSA(ctx, tenantTestAttrs("sys-key"))
	require.NoError(t, err)
	_, err = scoped.GenerateRSA(ctx, tenantTestAttrs("own-key"))
	require.NoError(t, err)

	sysKey, err := base.GetKeyByID(ctx, "software:signing:rsa:sys-key")
	require.NoError(t, err)

	ownAttrs := tenantTestAttrs("own-key")
	ownAttrs.TenantID = "tenant-a"
	want, err := provider.GetKey(ctx, ownAttrs)
	require.NoError(t, err)

	got, err := scoped.GetKeyByID(ctx, "software:signing:rsa:own-key")
	require.NoError(t, err)
	require.Equal(t, fmt.Sprintf("%T", want), fmt.Sprintf("%T", got),
		"the tenant view returns the provider's key type")
	require.Equal(t, fmt.Sprintf("%T", sysKey), fmt.Sprintf("%T", got),
		"the tenant view returns what the composite's by-ID path returns")
	require.True(t, rsaPublicOf(t, want).Equal(rsaPublicOf(t, got)), "the tenant's own key")

	_, err = scoped.GetKeyByID(ctx, "software:signing:rsa:sys-key")
	require.Error(t, err, "a system key is not reachable from the tenant view")
}
