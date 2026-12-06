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
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"
)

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
