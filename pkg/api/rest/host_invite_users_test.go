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

package rest

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	xkmstransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/invitetest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// unpublishedNodeUsers is a node whose user service is not serving yet; it
// counts the reads that reach it.
type unpublishedNodeUsers struct{ reads *atomic.Int32 }

func (n unpublishedNodeUsers) UserService() qrdbsdk.UserServicer {
	n.reads.Add(1)
	return nil
}

// TestNewHostServer_NodeUsersServeInvites covers the Codex P1 on #2296: a
// host built from HostConfig with NodeUsers reads invitations through that
// node, not through a QRDB client the public invite routes cannot use.
func TestNewHostServer_NodeUsersServeInvites(t *testing.T) {
	xkms.Reset()
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"mem": xkmsmocks.NewMockKeyStore()},
		DefaultBackend: "mem",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	t.Cleanup(func() { xkms.Reset() })

	// A plain user client: no guarded activation, so no invite client.
	svc.SetUserClients(struct{ qrdbtransport.UserClient }{&restMockUserClient{}}, &restMockRoleClient{})
	inviteStore, err := invitetest.New(restSingleStoreResolver{store: qrdbsdk.NewMemoryKVStore()})
	require.NoError(t, err)
	svc.SetInviteStore(inviteStore)
	tok, _, err := inviteStore.Create(context.Background(), "1", "", time.Hour)
	require.NoError(t, err)

	req := &xkmstransport.GetInviteRequest{TenantID: webauthntest.TenantID, Token: tok}
	_, err = svc.GetInvite(context.Background(), req)
	require.ErrorIs(t, err, xkms.ErrNotConfigured, "precondition: no invite user client yet")

	node := unpublishedNodeUsers{reads: &atomic.Int32{}}
	_, err = NewHostServer(context.Background(), &HostConfig{XKMSService: svc, NodeUsers: node})
	require.NoError(t, err)
	before := node.reads.Load()

	_, err = svc.GetInvite(context.Background(), req)
	require.NotErrorIs(t, err, xkms.ErrNotConfigured)
	require.Greater(t, node.reads.Load(), before, "GetInvite must read through NodeUsers")
}
