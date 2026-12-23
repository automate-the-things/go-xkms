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

package xkms

import (
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestRequireBackend_IMXEdgeLockNotCompiled proves a default build refuses
// the i.MX EdgeLock backend with a FeatureNotCompiledError that names its
// Makefile toggle and build tag.
func TestRequireBackend_IMXEdgeLockNotCompiled(t *testing.T) {
	if BackendIMXEdgeLock != BackendType(types.BackendTypeIMXEdgeLock) {
		t.Fatalf("BackendIMXEdgeLock = %q, want %q", BackendIMXEdgeLock, types.BackendTypeIMXEdgeLock)
	}
	factory, err := RequireBackend(BackendIMXEdgeLock)
	if factory != nil {
		t.Fatal("RequireBackend returned a factory for a backend not compiled in")
	}
	var featureErr *FeatureNotCompiledError
	if !errors.As(err, &featureErr) {
		t.Fatalf("RequireBackend = %v, want *FeatureNotCompiledError", err)
	}
	want := FeatureNotCompiledError{Feature: "imxedgelock", Toggle: "WITH_IMX_EDGELOCK", Tag: "imx_edgelock"}
	if *featureErr != want {
		t.Fatalf("RequireBackend error = %+v, want %+v", *featureErr, want)
	}
	if !errors.Is(err, ErrFeatureNotCompiled) || !strings.Contains(err.Error(), "WITH_IMX_EDGELOCK=1") {
		t.Fatalf("RequireBackend error %q does not name the toggle", err)
	}
}

// TestBackendTypeToStoreType_IMXEdgeLock proves a key on the i.MX EdgeLock
// backend carries its own store type, never the software fallback.
func TestBackendTypeToStoreType_IMXEdgeLock(t *testing.T) {
	if got := backendTypeToStoreType(types.BackendTypeIMXEdgeLock); got != types.StoreIMXEdgeLock {
		t.Fatalf("backendTypeToStoreType(%q) = %q, want %q", types.BackendTypeIMXEdgeLock, got, types.StoreIMXEdgeLock)
	}
}
