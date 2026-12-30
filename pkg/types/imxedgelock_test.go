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

package types

import (
	"errors"
	"testing"
)

// TestIMXEdgeLockIsBuiltin proves the i.MX EdgeLock backend and store type
// are built in: the store type is valid and parses, and an outside module
// cannot register a backend type under its name.
func TestIMXEdgeLockIsBuiltin(t *testing.T) {
	if BackendTypeIMXEdgeLock != "imxedgelock" || StoreIMXEdgeLock != "imxedgelock" {
		t.Fatalf("names = %q, %q, want imxedgelock", BackendTypeIMXEdgeLock, StoreIMXEdgeLock)
	}
	if !StoreIMXEdgeLock.IsValid() {
		t.Fatal("StoreIMXEdgeLock.IsValid() = false")
	}
	if got := ParseStoreType(" IMXEdgeLock "); got != StoreIMXEdgeLock {
		t.Fatalf("ParseStoreType = %q, want %q", got, StoreIMXEdgeLock)
	}
	if !IsBuiltinBackendType(BackendTypeIMXEdgeLock) {
		t.Fatal("IsBuiltinBackendType(BackendTypeIMXEdgeLock) = false")
	}
	factory := func(map[string]any) (KeyProvider, error) { return nil, nil }
	if err := RegisterBackendType(BackendTypeIMXEdgeLock, factory); !errors.Is(err, ErrBackendTypeRegistered) {
		t.Fatalf("RegisterBackendType = %v, want ErrBackendTypeRegistered", err)
	}
}
