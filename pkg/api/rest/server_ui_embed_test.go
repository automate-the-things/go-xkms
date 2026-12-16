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

//go:build !noui

package rest

import (
	"io/fs"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/web"
)

// TestUI_DefaultBuildEmbedsConsole checks a default build serves the embedded index.html at /ui/.
func TestUI_DefaultBuildEmbedsConsole(t *testing.T) {
	assets, ok := web.Assets()
	require.True(t, ok, "default build must embed the web console")

	index, err := fs.ReadFile(assets, "index.html")
	require.NoError(t, err)

	server := newUITestServer(t, &UIOptions{Enabled: true, Assets: assets})
	w := doUIRequest(t, server, "/ui/")
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, string(index), w.Body.String())
}
