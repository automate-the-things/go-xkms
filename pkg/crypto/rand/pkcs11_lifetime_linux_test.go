//go:build pkcs11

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

package rand

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNewPKCS11Resolver_FailedInitializeUnloadsTheModule: a module that does
// not initialize is not left in the process.
func TestNewPKCS11Resolver_FailedInitializeUnloadsTheModule(t *testing.T) {
	library := refusingModule(t)

	_, err := newPKCS11Resolver(&PKCS11Config{Module: library})
	require.Error(t, err)
	mapped, err := os.ReadFile("/proc/self/maps")
	require.NoError(t, err)
	require.NotContains(t, string(mapped), library, "the module is still loaded")
}
