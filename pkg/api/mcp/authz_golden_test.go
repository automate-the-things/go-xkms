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

package mcp

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/authzscan"
)

// TestMethodPermissions_ScanMatchesWireContract is the authzscan counterpart
// of TestMethodPermissions_MatchOtherTransports (authz_test.go): that test
// compares the runtime rpcMethods table's *values* against
// goldenMethodPermissions, which catches a repointed or widened permission
// but not a raw string literal that happens to carry the same value as the
// constant it replaced — Go evaluates "sign" and auth.ActionSign to the same
// string, so a value comparison cannot tell them apart. authzscan.ScanMap
// reads rpcMethods out of this package's own source instead, so it
// rejects a literal the moment it sees one (*authzscan.RawLiteralError),
// exactly as pkg/api/grpc's and pkg/api/rest's call-site goldens do for
// their own gates. Reusing goldenMethodPermissions here, rather than a
// second hand-maintained table, keeps the two tests from drifting apart.
func TestMethodPermissions_ScanMatchesWireContract(t *testing.T) {
	sites, err := authzscan.ScanMap(".", "rpcMethods", "handle", "handlePermission")
	require.NoError(t, err, "scanning this package's rpcMethods map must succeed")

	require.Len(t, sites, len(goldenMethodPermissions),
		"an entry was added to or removed from rpcMethods without updating the wire contract")

	found := make(map[string]string, len(sites))
	for _, site := range sites {
		_, dup := found[site.Key]
		require.False(t, dup, "duplicate method key %q at %s", site.Key, site.Pos)
		found[site.Key] = site.Pair()
	}

	for method, want := range goldenMethodPermissions {
		got, ok := found[method]
		require.True(t, ok, "method %q lost its rpcMethods entry", method)
		assert.Equal(t, want, got, "method %q", method)
	}

	for method, got := range found {
		want, ok := goldenMethodPermissions[method]
		require.True(t, ok, "method %q gained a rpcMethods entry without a wire-contract entry", method)
		assert.Equal(t, want, got, "method %q", method)
	}
}

// TestMethodPermissions_UserMethodsNameQRDBPermissions pins the user.*
// methods to go-qrdb's own users permissions (row #2610): scanning only the
// handlePermission registrations, which name a qrdbsdk.Permission* constant,
// must find every user.* method with its wire-contract pair. A user method
// registered through handle with a resource/action pair is missing here.
func TestMethodPermissions_UserMethodsNameQRDBPermissions(t *testing.T) {
	sites, err := authzscan.ScanMap(".", "rpcMethods", "", "handlePermission")
	require.NoError(t, err, "scanning the user methods for go-qrdb permission constants must succeed")

	got := make(map[string]string, len(sites))
	for _, site := range sites {
		if strings.HasPrefix(site.Key, "user.") {
			got[site.Key] = site.Pair()
		}
	}
	want := make(map[string]string)
	for method, pair := range goldenMethodPermissions {
		if strings.HasPrefix(method, "user.") {
			want[method] = pair
		}
	}
	require.NotEmpty(t, want)
	assert.Equal(t, want, got, "the user.* methods must name a qrdbsdk.PermissionUsers* constant")
}

// TestMethodPermissions_PasswordMethodsNameQRDBPermissions requires every
// password.* method to register through handlePermission with a go-qrdb
// qrdbsdk.PermissionPasswords* constant, its wire pair unchanged.
func TestMethodPermissions_PasswordMethodsNameQRDBPermissions(t *testing.T) {
	sites, err := authzscan.ScanMap(".", "rpcMethods", "", "handlePermission")
	require.NoError(t, err, "scanning the password methods for go-qrdb permission constants must succeed")

	got := make(map[string]string, len(sites))
	for _, site := range sites {
		if strings.HasPrefix(site.Key, "password.") {
			got[site.Key] = site.Pair()
		}
	}
	want := make(map[string]string)
	for method, pair := range goldenMethodPermissions {
		if strings.HasPrefix(method, "password.") {
			want[method] = pair
		}
	}
	require.NotEmpty(t, want)
	assert.Equal(t, want, got, "the password.* methods must name a qrdbsdk.PermissionPasswords* constant")
}

// TestMethodPermissions_PINAndPIVMethodsNameQRDBPermissions pins the pin:*
// and piv:* methods to go-qrdb's own permissions (row #2610): scanning only
// the handlePermission registrations must find every pin:* and piv:* method
// with its wire-contract pair.
func TestMethodPermissions_PINAndPIVMethodsNameQRDBPermissions(t *testing.T) {
	sites, err := authzscan.ScanMap(".", "rpcMethods", "", "handlePermission")
	require.NoError(t, err, "scanning the methods for go-qrdb permission constants must succeed")

	pinOrPIV := func(pair string) bool {
		return strings.HasPrefix(pair, "pin:") || strings.HasPrefix(pair, "piv:")
	}
	got := make(map[string]string, len(sites))
	for _, site := range sites {
		if pinOrPIV(site.Pair()) {
			got[site.Key] = site.Pair()
		}
	}
	want := make(map[string]string)
	for method, pair := range goldenMethodPermissions {
		if pinOrPIV(pair) {
			want[method] = pair
		}
	}
	require.NotEmpty(t, want)
	assert.Equal(t, want, got, "the pin:* and piv:* methods must name a qrdbsdk.PermissionPIN*/PermissionPIV* constant")
}

// TestMethodPermissions_SSHMethodsNameQRDBPermissions pins the ssh.* methods
// to go-qrdb's own PermissionSSH* constants through handlePermission.
func TestMethodPermissions_SSHMethodsNameQRDBPermissions(t *testing.T) {
	sites, err := authzscan.ScanMap(".", "rpcMethods", "", "handlePermission")
	require.NoError(t, err, "scanning the methods for go-qrdb permission constants must succeed")

	got := make(map[string]string, len(sites))
	for _, site := range sites {
		if strings.HasPrefix(site.Pair(), "ssh:") {
			got[site.Key] = site.Pair()
		}
	}
	want := make(map[string]string)
	for method, pair := range goldenMethodPermissions {
		if strings.HasPrefix(pair, "ssh:") {
			want[method] = pair
		}
	}
	require.NotEmpty(t, want)
	assert.Equal(t, want, got, "the ssh.* methods must name a qrdbsdk.PermissionSSH* constant")
}

// TestMethodPermissions_CertMethodsNameQRDBPermissions requires every certs:*
// method (the xkms certificate store and the xkms.ca.* methods) to register
// through handlePermission with a go-qrdb qrdbsdk.PermissionCerts* constant,
// with its wire pair unchanged. The scan reads only handlePermission, so a
// certs method left on handle drops out of got and fails here.
func TestMethodPermissions_CertMethodsNameQRDBPermissions(t *testing.T) {
	sites, err := authzscan.ScanMap(".", "rpcMethods", "", "handlePermission")
	require.NoError(t, err, "scanning the methods for go-qrdb permission constants must succeed")

	got := make(map[string]string, len(sites))
	for _, site := range sites {
		if strings.HasPrefix(site.Pair(), "certs:") {
			got[site.Key] = site.Pair()
		}
	}
	want := make(map[string]string)
	for method, pair := range goldenMethodPermissions {
		if strings.HasPrefix(pair, "certs:") {
			want[method] = pair
		}
	}
	require.NotEmpty(t, want)
	assert.Equal(t, want, got, "the certs:* methods must name a qrdbsdk.PermissionCerts* constant")
}

// TestMethodPermissions_KeyMethodsNameQRDBPermissions proves every keys:*
// method (xkms key and crypto methods, sealStore.*, frost.*) registers
// through handlePermission with a qrdbsdk.PermissionKeys* constant or, for
// sealStore.reseal, the xkms-owned xkms.PermissionKeysUpdate.
func TestMethodPermissions_KeyMethodsNameQRDBPermissions(t *testing.T) {
	sites, err := authzscan.ScanMap(".", "rpcMethods", "", "handlePermission")
	require.NoError(t, err, "scanning the methods for whole permission constants must succeed")

	got := make(map[string]string, len(sites))
	for _, site := range sites {
		if strings.HasPrefix(site.Pair(), "keys:") {
			got[site.Key] = site.Pair()
		}
	}
	want := make(map[string]string)
	for method, pair := range goldenMethodPermissions {
		if strings.HasPrefix(pair, "keys:") {
			want[method] = pair
		}
	}
	require.NotEmpty(t, want)
	assert.Equal(t, want, got, "the keys:* methods must name a qrdbsdk.PermissionKeys* constant or xkms.PermissionKeysUpdate")
	assert.Equal(t, "keys:update", got["sealStore.reseal"])
}

// TestMethodPermissions_NoRawLiterals proves no handle(...) entry in
// rpcMethods spells its resource or action as a string literal. authzscan.ScanMap
// returns a *authzscan.RawLiteralError the moment it sees one, so a
// successful scan is the proof. This is the regression guard go-xkms#1232
// added: pkg/api/rest/routes.go carried this exact defect (raw "derive",
// "wrap", "unwrap" literals) with no test that would have caught it here.
func TestMethodPermissions_NoRawLiterals(t *testing.T) {
	sites, err := authzscan.ScanMap(".", "rpcMethods", "handle", "handlePermission")
	require.NoError(t, err, "every rpcMethods entry must name a pkg/auth constant, never a string literal")
	require.NotEmpty(t, sites)
}
