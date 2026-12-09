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

	"github.com/stretchr/testify/require"

	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestReexport_ServiceErrDefaultBackendNotFound pins the fail-closed default
// backend sentinel, so xkey matches it with errors.Is through sdk/go.
func TestReexport_ServiceErrDefaultBackendNotFound(t *testing.T) {
	require.Same(t, pkgxkms.ErrDefaultBackendNotFound, ServiceErrDefaultBackendNotFound)
}
