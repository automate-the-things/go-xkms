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

//go:build imx_edgelock

package imxedgelock

import (
	"errors"
	"testing"
)

// TestIMXEdgeLockNewWithoutDriverRefuses proves a binary built with the
// imx_edgelock tag but without a driver never opens a backend under the ELE's
// name, and does not claim that the backend is not compiled in.
func TestIMXEdgeLockNewWithoutDriverRefuses(t *testing.T) {
	for _, cfg := range []*Config{nil, {}} {
		b, err := New(cfg)
		if b != nil {
			t.Fatalf("New(%v) returned a backend, want nil", cfg)
		}
		if !errors.Is(err, ErrDeviceUnsupported) {
			t.Fatalf("New(%v) = %v, want errors.Is ErrDeviceUnsupported", cfg, err)
		}
		if errors.Is(err, ErrNotCompiledIn) {
			t.Fatalf("New(%v) = %v, must not be ErrNotCompiledIn in a tagged build", cfg, err)
		}
	}
}
