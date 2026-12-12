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

package apimodule

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestModules_AreQRDBServerModules checks both modules register through the
// qrdb SDK server subpackage with the surfaces the unified server consults.
func TestModules_AreQRDBServerModules(t *testing.T) {
	m, err := NewModule(func() *xkms.XKMSService { return nil })
	require.NoError(t, err)
	admin, err := NewAdminModule(func() http.Handler { return nil },
		[]AdminRoute{{Method: http.MethodGet, Path: "/api/v1/acme/accounts"}})
	require.NoError(t, err)

	var mod any = m
	_, ok := mod.(qrdbserver.ServiceModule)
	require.True(t, ok, "Module is a qrdbserver.ServiceModule")
	_, ok = mod.(qrdbserver.ModuleAuthFallback)
	require.True(t, ok, "Module is a qrdbserver.ModuleAuthFallback")
	_, ok = mod.(qrdbserver.ModuleMCPToolPermissioner)
	require.True(t, ok, "Module is a qrdbserver.ModuleMCPToolPermissioner")

	var adminMod any = admin
	_, ok = adminMod.(qrdbserver.ServiceModule)
	require.True(t, ok, "AdminModule is a qrdbserver.ServiceModule")

	require.NotNil(t, qrdbserver.WithModule(m))
	require.NotNil(t, qrdbserver.WithModule(admin))
}
