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
	sumdb "golang.org/x/mod/sumdb/tlog"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// tlogNodeConfig returns the configuration of a node with a CA and RBAC: the
// transparency log verbs refuse every caller when no authorizer is enabled.
func tlogNodeConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := reproCA793Config(t, t.TempDir())
	cfg.Auth.EnableRBAC = true
	return cfg
}

// TestTransparencyLog_OverTheNode (#1601): the service New wires appends to,
// signs and proves a tenant's log on the real node, whose authorizer decides
// on the caller and on the service principal alike.
func TestTransparencyLog_OverTheNode(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	s, err := New(tlogNodeConfig(t))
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

// TestTransparencyLog_CAIssuances (#1601): the certificates the node's CA
// issues are proved through the verbs: head, inclusion proof, issue again,
// consistency proof.
func TestTransparencyLog_CAIssuances(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	s, err := New(tlogNodeConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Shutdown() })
	svc := s.XKMSService()
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "auditor", TenantID: qrdbsdk.SystemTenantID,
		ScopePermissions: []string{"transparency_log:get", "vlog:head", "vlog:proof"},
	})
	issue := func(cn string) *transport.TransparencyLogHeadResponse {
		t.Helper()
		_, err := svc.IssueCertificate(context.Background(), &transport.IssueCertificateRequest{CommonName: cn, Profile: "server"})
		require.NoError(t, err)
		head, err := svc.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{Log: tlog.LogIssuance})
		require.NoError(t, err)
		return head
	}

	first := issue("one.example")
	inclusion, err := svc.TransparencyLogInclusionProof(ctx, &transport.TransparencyLogInclusionProofRequest{
		Log: tlog.LogIssuance, Index: first.Size - 1, Size: first.Size})
	require.NoError(t, err)
	require.Equal(t, first.Size, inclusion.Size)

	second := issue("two.example")
	require.Greater(t, second.Size, first.Size)
	proof, err := svc.TransparencyLogConsistencyProof(ctx, &transport.TransparencyLogConsistencyProofRequest{
		Log: tlog.LogIssuance, Size1: first.Size, Size2: second.Size})
	require.NoError(t, err)
	hashes := make(sumdb.TreeProof, len(proof.Hashes))
	for i, h := range proof.Hashes {
		require.Len(t, h, sumdb.HashSize)
		hashes[i] = sumdb.Hash(h)
	}
	require.NoError(t, sumdb.CheckTree(hashes, int64(second.Size), sumdb.Hash(second.Root), int64(first.Size), sumdb.Hash(first.Root)))
}

// TestTransparencyLog_TenantsOverTheNode (#1601): on the real node a tenant's
// caller appends to and reads its own log, and never the system tenant's.
func TestTransparencyLog_TenantsOverTheNode(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := tlogNodeConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	s, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Shutdown() })
	svc := s.XKMSService()
	const tenant = "tlog-tenant"
	_, err = svc.CreateTenant(context.Background(), &transport.CreateTenantRequest{
		AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(), ID: tenant, Name: "Tenant",
	})
	require.NoError(t, err)
	caller := func(tenant string) context.Context {
		return auth.WithIdentity(context.Background(), &auth.Identity{
			Subject: "builder", TenantID: tenant,
			ScopePermissions: []string{"transparency_log:append_external", "transparency_log:get", "vlog:append", "vlog:head", "vlog:proof"},
		})
	}
	entry := &transport.TransparencyLogAppendRequest{Kind: tlog.KindExternal, Event: "deploy", SHA256: strings.Repeat("ab", 32)}
	named := &transport.TransparencyLogHeadRequest{Log: tlog.LogExternal}
	for range 3 {
		_, err = svc.TransparencyLogAppend(caller(qrdbsdk.SystemTenantID), entry)
		require.NoError(t, err)
	}

	// The system tenant's log of the same name is not the tenant's.
	_, err = svc.TransparencyLogHead(caller(tenant), named)
	var missing *tlog.LogNotFoundError
	require.ErrorAs(t, err, &missing)

	got, err := svc.TransparencyLogAppend(caller(tenant), entry)
	require.NoError(t, err)
	require.Zero(t, got.Index)
	head, err := svc.TransparencyLogHead(caller(tenant), named)
	require.NoError(t, err)
	require.Equal(t, uint64(1), head.Size)
	require.True(t, strings.HasPrefix(string(head.Checkpoint), tenant+"/external\n1\n"), "checkpoint %q", head.Checkpoint)

	// Naming the other tenant is refused in both directions.
	for from, to := range map[string]string{tenant: qrdbsdk.SystemTenantID, qrdbsdk.SystemTenantID: tenant} {
		_, err = svc.TransparencyLogHead(caller(from), &transport.TransparencyLogHeadRequest{TenantID: to, Log: tlog.LogExternal})
		require.Error(t, err, "%s reads the log of %s", from, to)
	}
}
