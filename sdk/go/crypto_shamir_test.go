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

package xkms

import (
	"testing"
)

// TestShamirVerifyShare_ProtectedShare checks that a nil share is reported, never dereferenced.
func TestShamirVerifyShare_ProtectedShare(t *testing.T) {
	if err := ShamirVerifyShare(nil, nil); err == nil {
		t.Fatal("ShamirVerifyShare accepted a nil share")
	}
}
