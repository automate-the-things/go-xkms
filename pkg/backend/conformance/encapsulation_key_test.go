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

package conformance

import "testing"

// TestEncapsulationKey_Equal compares keys by parameter set and encoding. Two
// keys without an encoding are not the same key.
func TestEncapsulationKey_Equal(t *testing.T) {
	key := encapsulationKey{alg: "ML-KEM-768", encoded: "key"}
	for name, tt := range map[string]struct {
		a, b encapsulationKey
		want bool
	}{
		"the same key":           {key, key, true},
		"another key":            {key, encapsulationKey{alg: key.alg, encoded: "other"}, false},
		"another parameter set":  {key, encapsulationKey{alg: "ML-KEM-1024", encoded: key.encoded}, false},
		"both without encoding":  {encapsulationKey{alg: key.alg}, encapsulationKey{alg: key.alg}, false},
		"other without encoding": {key, encapsulationKey{alg: key.alg}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := tt.a.Equal(tt.b); got != tt.want {
				t.Errorf("Equal = %v, want %v", got, tt.want)
			}
		})
	}
}
