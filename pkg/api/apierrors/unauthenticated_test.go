// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package apierrors

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestPlatformTables_ClassifyUnauthenticated is #2664: the platform-scoped
// services and the key-version model refuse a context with no identity with
// auth.ErrUnauthenticated, which every table classifies as unauthenticated,
// never as an internal fault.
func TestPlatformTables_ClassifyUnauthenticated(t *testing.T) {
	err := fmt.Errorf("op: %w", auth.ErrUnauthenticated)
	for name, table := range map[string][]SentinelClass{
		"seal store": SealStoreSentinelClasses,
		"PIV":        PIVSentinelClasses,
		"trust root": TrustRootSentinelClasses,
		"PIN":        PINSentinelClasses,
	} {
		got, ok := ClassOf(table, err)
		assert.True(t, ok, name)
		assert.Equal(t, ClassUnauthenticated, got, name)
	}
	got, ok := KeyVersionClassOf(err)
	assert.True(t, ok, "key version")
	assert.Equal(t, ClassUnauthenticated, got, "key version")
	got, ok = TPMPolicyClassOf(err)
	assert.True(t, ok, "TPM policy")
	assert.Equal(t, ClassUnauthenticated, got, "TPM policy")
}
