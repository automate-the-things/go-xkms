//go:build qrdb_vlog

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

package server

import (
	"context"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestTransparencyLog_OverTheNode (#1601): the service New wires appends to,
// signs and proves a tenant's log on the real node, whose authorizer decides
// on the caller and on the service principal alike.
func TestTransparencyLog_OverTheNode(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	s, err := New(reproCA793Config(t, t.TempDir()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Shutdown() })
	svc := s.XKMSService()

	caller := func(perms ...string) context.Context {
		return auth.WithIdentity(context.Background(), &auth.Identity{
			Subject: "builder", TenantID: qrdbsdk.SystemTenantID, ScopePermissions: perms,
		})
	}
	ctx := caller("transparency_log:append_external", "transparency_log:get", "vlog:append", "vlog:head", "vlog:proof")
	entry := &transport.TransparencyLogAppendRequest{Kind: tlog.KindExternal, Event: "deploy", SHA256: strings.Repeat("ab", 32)}
	for want := uint64(0); want < 2; want++ {
		got, err := svc.TransparencyLogAppend(ctx, entry)
		require.NoError(t, err)
		require.Equal(t, &transport.TransparencyLogAppendResponse{Log: tlog.LogExternal, Index: want}, got)
	}

	head, err := svc.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{Log: tlog.LogExternal})
	require.NoError(t, err)
	require.Equal(t, uint64(2), head.Size)
	require.True(t, strings.HasPrefix(string(head.Checkpoint), qrdbsdk.SystemTenantID+"/external\n2\n"), "checkpoint %q", head.Checkpoint)

	inclusion, err := svc.TransparencyLogInclusionProof(ctx, &transport.TransparencyLogInclusionProofRequest{Log: tlog.LogExternal, Index: 1, Size: 2})
	require.NoError(t, err)
	require.Len(t, inclusion.Hashes, 1)
	consistency, err := svc.TransparencyLogConsistencyProof(ctx, &transport.TransparencyLogConsistencyProofRequest{Log: tlog.LogExternal, Size1: 1, Size2: 2})
	require.NoError(t, err)
	require.Len(t, consistency.Hashes, 1)

	// go-qrdb refuses a caller its own grants do not admit.
	_, err = svc.TransparencyLogAppend(caller("transparency_log:append_external"), entry)
	require.Error(t, err)
}
