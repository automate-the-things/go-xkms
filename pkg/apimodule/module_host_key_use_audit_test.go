// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package apimodule

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestModule_HostStores_KeyUseAuditReachesHostSink proves the module's
// composition root routes key-use events to the host node's audit sink.
func TestModule_HostStores_KeyUseAuditReachesHostSink(t *testing.T) {
	ctx := context.Background()
	sink := qrdbsdk.NewAuditRingBuffer(8)
	node, err := testutil.NewFirstBootNode(t, qrdbsdk.WithAuditLogger(sink))
	require.NoError(t, err)
	svc := hostdeps.NewService(t)
	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithQRDBClient(node.Client))
	require.NoError(t, err)

	stores := m.hostStores(svc)
	require.NotNil(t, stores.KeyUseAudit)
	require.NoError(t, stores.KeyUseAudit.Emit(ctx, qrdbsdk.NodeAuditEvent{
		Actor:    "alice",
		Resource: "keys",
		Action:   xkms.KeyUseAuditAction,
		Outcome:  "allow",
	}))

	page, err := sink.Query(ctx, qrdbsdk.NodeAuditFilter{Action: xkms.KeyUseAuditAction})
	require.NoError(t, err)
	require.Len(t, page.Events, 1)
	require.Equal(t, "alice", page.Events[0].Actor)
}
