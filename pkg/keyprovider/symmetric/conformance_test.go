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

package symmetric_test

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/conformance"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/symmetric"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestConformance runs the backend conformance suite against the symmetric
// backend, which holds no asymmetric key: every capability it claims works,
// and every one it denies is refused with the typed unsupported error.
func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Target{
		// The symmetric backend has no store type of its own: its keys are
		// software keys.
		StoreType: types.StoreSoftware,
		New: func(t *testing.T) types.KeyProvider {
			t.Helper()
			kp, err := symmetric.NewBackend(&symmetric.Config{KeyStorage: storage.New()})
			if err != nil {
				t.Fatalf("symmetric.NewBackend: %v", err)
			}
			return kp
		},
	})
}
