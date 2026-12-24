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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestDeviceClassOf classifies the device verbs' errors, bare and wrapped:
// the service's Authorizer refusal is permission denied (never internal),
// a duplicate pair already exists, an unknown device is not found, a share
// of a revoked device fails its precondition, an invalid share subject is an
// invalid argument, and a registry that is not wired is unavailable.
func TestDeviceClassOf(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want Class
	}{
		{"authorizer refusal", fmt.Errorf("authorize: %w", &qrdbsdk.PermissionDeniedError{Resource: "device", Action: "pair"}), ClassPermissionDenied},
		{"unauthenticated", auth.ErrUnauthenticated, ClassUnauthenticated},
		{"not configured", xkms.ErrNotConfigured, ClassUnavailable},
		{"nil request", xkms.ErrNilRequest, ClassInvalidArgument},
		{"invalid tenant", devicereg.ErrInvalidTenant, ClassInvalidArgument},
		{"invalid id", fmt.Errorf("pair: %w", devicereg.ErrInvalidID), ClassInvalidArgument},
		{"invalid device", devicereg.ErrInvalidDevice, ClassInvalidArgument},
		{"exists", fmt.Errorf("pair: %w", devicereg.ErrDeviceExists), ClassAlreadyExists},
		{"not found", fmt.Errorf("revoke: %w", devicereg.ErrDeviceNotFound), ClassNotFound},
		{"revoke conflict", devicereg.ErrRevokeConflict, ClassUnavailable},
		{"invalid share", fmt.Errorf("share: %w", devicereg.ErrInvalidShare), ClassInvalidArgument},
		{"share of a revoked device", fmt.Errorf("share: %w", devicereg.ErrDeviceRevoked), ClassFailedPrecondition},
		{"share conflict", devicereg.ErrShareConflict, ClassUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := DeviceClassOf(tt.err)
			assert.True(t, ok)
			assert.Equal(t, tt.want, got)
		})
	}

	_, ok := DeviceClassOf(nil)
	assert.False(t, ok, "nil is not classified")
	_, ok = DeviceClassOf(errors.New("disk on fire"))
	assert.False(t, ok, "an unknown error stays unclassified (internal)")
}
