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

//go:build pkcs11

package pkcs11

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestBackend_FailedInitializeUnloadsTheModule: a module that does not
// initialize is not left in the process.
func TestBackend_FailedInitializeUnloadsTheModule(t *testing.T) {
	library := buildModuleFixture(t, "refusing_module.c")
	b := &Backend{config: &Config{Library: library}}

	for range 2 {
		require.Error(t, b.ensureP11Context())
		mapped, err := os.ReadFile("/proc/self/maps")
		require.NoError(t, err)
		require.NotContains(t, string(mapped), library, "the module is still loaded")
	}
}
