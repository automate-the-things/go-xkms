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

package frontend

import (
	"io/fs"
	"strings"
	"testing"
)

// TestAssets_ShipThirdPartyNotices proves the embedded frontend carries the
// license text of the code it bundles: the minifier drops license comments,
// and the xterm.js MIT license requires its copyright and permission notice
// in every copy.
func TestAssets_ShipThirdPartyNotices(t *testing.T) {
	data, err := fs.ReadFile(Assets, "dist/THIRD-PARTY-NOTICES.md")
	if err != nil {
		t.Fatalf("embedded dist has no third-party notices: %v", err)
	}
	notices := string(data)
	for _, want := range []string{
		"## @xterm/xterm",
		"Copyright (c) 2017-2019, The xterm.js authors",
		"The above copyright notice and this permission notice shall be included in",
	} {
		if !strings.Contains(notices, want) {
			t.Errorf("third-party notices lack %q", want)
		}
	}
}
