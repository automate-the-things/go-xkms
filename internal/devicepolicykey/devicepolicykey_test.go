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

package devicepolicykey

import "testing"

func TestIsKeyName(t *testing.T) {
	for name, want := range map[string]bool{
		KeyCN:                       true,
		"XKMS-Device-Share-Policy":  true,
		"xkms-device-share-policy-": false,
		"xkms-device-share":         false,
		"tenant-1/" + KeyCN:         false,
		"":                          false,
	} {
		if got := IsKeyName(name); got != want {
			t.Errorf("IsKeyName(%q) = %v, want %v", name, got, want)
		}
	}
}
