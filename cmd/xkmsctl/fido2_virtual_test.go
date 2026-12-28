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

//go:build integration && fido2

package main

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/fido2"
)

// TestVirtualFIDO2HandlerFactory_RequireResidentKey registers a credential
// that is not resident, with and without the setting. The setting must give the
// device's own operation-denied status, not just any enrollment error.
func TestVirtualFIDO2HandlerFactory_RequireResidentKey(t *testing.T) {
	for _, required := range []string{"", "true"} {
		t.Run("required="+required, func(t *testing.T) {
			t.Setenv("FIDO2_USE_VIRTUAL", "true")
			t.Setenv("FIDO2_VIRTUAL_STATE_DIR", t.TempDir())
			t.Setenv("FIDO2_VIRTUAL_REQUIRE_RESIDENT_KEY", required)
			handler, err := virtualFIDO2HandlerFactory(&fido2.DefaultConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = handler.Close() }()
			_, err = handler.EnrollKey(fido2.DefaultEnrollmentConfig("user"))
			if required == "" {
				if err != nil {
					t.Errorf("EnrollKey without the setting: %v", err)
				}
				return
			}
			// The status error has no exported name: it is the innermost one.
			status := err
			for next := errors.Unwrap(status); next != nil; next = errors.Unwrap(status) {
				status = next
			}
			if status == nil || status.Error() != "operation denied" {
				t.Errorf("EnrollKey with the setting: error = %v, want operation denied", err)
			}
		})
	}
}
