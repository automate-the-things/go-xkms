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

package grpc

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// withKeyPolicyStore wires an in-memory key policy store into the global service when it has none.
func withKeyPolicyStore(t *testing.T) *xkms.XKMSService {
	t.Helper()
	svc, err := xkms.Get()
	require.NoError(t, err)
	if svc.KeyPolicyStore() == nil {
		store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
		require.NoError(t, err)
		svc.SetKeyPolicyStore(store)
	}
	return svc
}

// purgeDeletedKeys purges every key whose default deletion window has run out.
func purgeDeletedKeys(t *testing.T, svc *xkms.XKMSService) {
	t.Helper()
	_, err := svc.PurgeAllDueKeys(context.Background(), time.Now().Add(keypolicy.DefaultDeletionWindow+time.Minute))
	require.NoError(t, err)
}
