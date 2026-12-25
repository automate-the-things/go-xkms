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

//go:build !imx_edgelock

package imxedgelock

import (
	"errors"
	"strings"
	"testing"
)

// TestIMXEdgeLockStubNewRefuses proves a binary built without the
// imx_edgelock tag never opens a backend under the ELE's name: New refuses
// with ErrNotCompiledIn, whose message names the build tag and the toggle.
func TestIMXEdgeLockStubNewRefuses(t *testing.T) {
	for _, cfg := range []*Config{nil, {}} {
		b, err := New(cfg)
		if b != nil {
			t.Fatalf("New(%v) returned a backend, want nil", cfg)
		}
		if !errors.Is(err, ErrNotCompiledIn) {
			t.Fatalf("New(%v) = %v, want errors.Is ErrNotCompiledIn", cfg, err)
		}
		for _, want := range []string{`"imx_edgelock"`, "WITH_IMX_EDGELOCK"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("New(%v) error %q does not name %s", cfg, err, want)
			}
		}
	}
}
