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

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/xkey/pkg/pairing"
)

// With no backend policy the host's own answer stands; with one, a
// permission holds only when both the host and the backend allow it.
func TestDeviceSharePolicy_BackendCapsTheHostAnswer(t *testing.T) {
	var none *DeviceSharePolicy
	refuses := &DeviceSharePolicy{}
	allows := &DeviceSharePolicy{AllowUnattestableDevices: true, AllowSecretExport: true}

	for _, local := range []bool{false, true} {
		assert.Equal(t, local, none.CapUnattestablePairing(local), "no backend policy: the host's answer %v stands", local)
		assert.Equal(t, local, none.CapSecretExport(local), "no backend policy: the host's answer %v stands", local)
		assert.False(t, refuses.CapUnattestablePairing(local), "a backend that refuses refuses")
		assert.False(t, refuses.CapSecretExport(local), "a backend that refuses refuses")
		assert.Equal(t, local, allows.CapUnattestablePairing(local), "a backend that allows never widens the host's %v", local)
		assert.Equal(t, local, allows.CapSecretExport(local), "a backend that allows never widens the host's %v", local)
	}
}

func TestDeviceSharePolicy_BackendCapsTheApplicationList(t *testing.T) {
	local := pairing.ApplicationPolicy{AllowedApplications: []pairing.AllowedApplication{
		{PackageName: "com.example.a", SigningDigests: []string{digestA, digestB}},
		{PackageName: "com.example.b", SigningDigests: []string{digestC}},
	}}

	var none *DeviceSharePolicy
	assert.Equal(t, local, none.CapApplicationPolicy(local), "no backend policy: the host's list stands")

	backend := &DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
		{PackageName: "com.example.a", SigningDigests: []string{digestB}},
		{PackageName: "com.example.c", SigningDigests: []string{digestC}},
	}}
	got := backend.CapApplicationPolicy(local)
	capped := DeviceSharePolicy{AllowedApplications: got.AllowedApplications, AllowUnpinnedSignatures: got.AllowUnpinnedSignatures}
	assert.True(t, acceptsApp(t, capped, "com.example.a", digestB), "both allow a with digest B")
	assert.False(t, acceptsApp(t, capped, "com.example.a", digestA), "the backend does not pin digest A")
	assert.False(t, acceptsApp(t, capped, "com.example.b", digestC), "the backend does not list b")
	assert.False(t, acceptsApp(t, capped, "com.example.c", digestC), "the host does not list c")

	assert.Empty(t, (&DeviceSharePolicy{}).CapApplicationPolicy(local).AllowedApplications,
		"a backend that lists no application leaves nothing to pair")
}
