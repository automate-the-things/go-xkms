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
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/continuous"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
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

// TestVerdictClassOf_ServicePermissionRefusal: a refusal by the service's
// own authorizer, after the transport gate allowed the call, is a denial
// (or unauthenticated without an identity), never an internal error (Codex
// P1 on #2111, tables.go:374).
func TestVerdictClassOf_ServicePermissionRefusal(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want Class
	}{
		"denied":      {&xkms.VerdictPermissionError{Permission: "attestation_verdicts:create", Err: errors.New("role lacks permission")}, ClassPermissionDenied},
		"no identity": {&xkms.VerdictPermissionError{Permission: "attestation_verdicts:create", Err: auth.ErrUnauthenticated}, ClassUnauthenticated},
	} {
		if class, ok := VerdictClassOf(tc.err); !ok || class != tc.want {
			t.Fatalf("%s: VerdictClassOf = %v, %v; want %v", name, class, ok, tc.want)
		}
	}
}
