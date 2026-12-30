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

package auth

import (
	"context"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// committingNodeUsers stores updates the way the node's user store does: an
// update is judged by its Guard against the record as committed, then
// written. beforeCommit runs once, between the caller's read and the commit,
// so a test can land a concurrent write in that window.
type committingNodeUsers struct {
	*fakeNodeUsers
	beforeCommit func()
}

func (c *committingNodeUsers) UpdateUser(ctx context.Context, req *qrdbsdk.UpdateUserRequest) (*qrdbsdk.User, error) {
	if hook := c.beforeCommit; hook != nil {
		c.beforeCommit = nil
		hook()
	}
	prior := *c.users[req.ID]
	next := prior
	if req.Name != "" {
		next.Name = req.Name
	}
	if req.Lifecycle != "" {
		next.Lifecycle = req.Lifecycle
	}
	if req.Guard != nil {
		if err := req.Guard(&prior, &next); err != nil {
			return nil, err
		}
	}
	c.users[req.ID] = &next
	return &next, nil
}

func TestCeremonyUsers_ActivationIsConditionalOnPending(t *testing.T) {
	ctx := context.Background()
	_, base, authorized := newCeremonyFixture()
	node := &committingNodeUsers{fakeNodeUsers: base}
	users := NewCeremonyUsers(ceremonyTenant, func() CeremonyUserService { return node }, authorized)
	activate := func(name string) error {
		_, err := users.UpdateUser(ctx, &qrdbtransport.UpdateUserRequest{
			ID: 2, Name: name, Lifecycle: string(qrdbsdk.LifecycleActive),
		})
		return err
	}

	// Both activations read the invitation while it is pending; the second
	// commits first, inside the first one's read-to-write window.
	var winnerErr error
	node.beforeCommit = func() { winnerErr = activate("Winner") }
	loserErr := activate("Loser")

	require.NoError(t, winnerErr, "the first activation to commit succeeds")
	require.Error(t, loserErr, "a second activation of the same invitation fails")
	stored := base.users[2]
	assert.Equal(t, "Winner", stored.Name, "the losing activation leaves the stored user unchanged")
	assert.Equal(t, qrdbsdk.LifecycleActive, stored.Lifecycle)
	assert.Empty(t, authorized.calls)
}

// TestWireUser_ProjectsBindingsThroughSDKTypes pins that the ceremony
// client projects cert and role bindings onto the wire user in full and in
// order (expired bindings included, NotAfter as RFC 3339, empty when the
// binding does not expire), using only the go-qrdb SDK's types.
func TestWireUser_ProjectsBindingsThroughSDKTypes(t *testing.T) {
	expiry := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))
	u := &qrdbsdk.User{
		ID:       1,
		TenantID: "tenant-b",
		CertBindings: []qrdbsdk.CertBinding{
			{Thumbprint: "tp-1", Kind: qrdbsdk.CertBindingSPKIThumbprint, NotAfter: expiry},
			{Thumbprint: "tp-2", Kind: qrdbsdk.CertBindingSPKIThumbprint},
		},
		RoleBindings: []qrdbsdk.RoleBinding{{RoleID: "admin", TenantID: "tenant-b"}},
	}

	got := wireUser(u)
	require.Equal(t, []qrdbtransport.CertBinding{
		{Thumbprint: "tp-1", Kind: qrdbsdk.CertBindingSPKIThumbprint.String(), NotAfter: "2026-01-02T02:04:05Z"},
		{Thumbprint: "tp-2", Kind: qrdbsdk.CertBindingSPKIThumbprint.String()},
	}, got.CertBindings)
	require.Equal(t, []qrdbtransport.RoleBinding{{RoleID: "admin", TenantID: "tenant-b"}}, got.RoleBindings)

	empty := wireUser(&qrdbsdk.User{ID: 2})
	require.Nil(t, empty.CertBindings)
	require.Nil(t, empty.RoleBindings)
	require.Nil(t, wireUser(nil))
}
