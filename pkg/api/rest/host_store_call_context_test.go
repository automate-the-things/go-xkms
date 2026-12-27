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

package rest

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"
)

// TestSystemStoreCallContext_BindsSystemTenant pins that the self-built
// host's refresh-store calls run under the system tenant even when the
// request targets another (a tenant administrator disabling a user), as
// xkmsd's refreshStoreCallContext binds them, so the service principal is
// not refused and the revocation reaches the records.
func TestSystemStoreCallContext_BindsSystemTenant(t *testing.T) {
	require.Nil(t, systemStoreCallContext(nil))

	var seen string
	bind := systemStoreCallContext(func(ctx context.Context) (context.Context, error) {
		seen, _ = qrdbsdk.TenantFromContext(ctx)
		return ctx, nil
	})
	require.NotNil(t, bind)
	_, err := bind(qrdbsdk.ContextWithTenant(context.Background(), "tenant-b"))
	require.NoError(t, err)
	require.Equal(t, qrdbsdk.SystemTenantID, seen)
}
