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

package quantum_test

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/conformance"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestConformance runs the backend conformance suite against the quantum
// backend, which holds only ML-DSA and ML-KEM keys: every capability it
// claims works, and every one it denies is refused with the typed unsupported
// error.
func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Target{
		New: func(t *testing.T) types.KeyProvider {
			t.Helper()
			kp, err := quantum.New(storage.New())
			if err != nil {
				t.Fatalf("quantum.New: %v", err)
			}
			return kp
		},
	})
}
