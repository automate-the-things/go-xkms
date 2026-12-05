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

	"github.com/jeremyhahn/go-xkms/pkg/attestation/continuous"
)

// TestVerdictClassOf_DeviceNotFound: an on-demand re-attestation of a
// device the composing product does not know is not found (404), as
// docs/attestation-verifier/api.md states.
func TestVerdictClassOf_DeviceNotFound(t *testing.T) {
	err := fmt.Errorf("reattest: %w", &continuous.DeviceNotFoundError{Tenant: "acme", DeviceID: "ghost"})
	if class, ok := VerdictClassOf(err); !ok || class != ClassNotFound {
		t.Fatalf("VerdictClassOf = %v, %v; want ClassNotFound", class, ok)
	}
}
