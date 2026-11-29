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

//go:build noui

package rest

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/web"
)

// TestUI_NoUIBuildServesNoConsole checks a noui build has no assets and answers 404 at /ui/.
func TestUI_NoUIBuildServesNoConsole(t *testing.T) {
	assets, ok := web.Assets()
	assert.False(t, ok, "noui build must not embed the web console")

	opts := &UIOptions{Enabled: true}
	if ok {
		opts.Assets = assets
	}
	server := newUITestServer(t, opts)
	w := doUIRequest(t, server, "/ui/")
	assert.Equal(t, http.StatusNotFound, w.Code)
}
