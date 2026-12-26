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

package grpc

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestUnauthenticatedMapsToUnauthenticated is #2664: a service refusal of a
// context with no identity is codes.Unauthenticated in the tenant, platform
// store, PIN, PIV and trust-root mappers, never Internal.
func TestUnauthenticatedMapsToUnauthenticated(t *testing.T) {
	err := fmt.Errorf("op: %w", auth.ErrUnauthenticated)
	for name, mapped := range map[string]error{
		"tenant":         mapTenantError(err, "op"),
		"platform store": mapSealStoreError(err),
		"PIN":            mapPINError(err, "op"),
		"PIV":            mapPIVError(err, "op"),
		"trust root":     mapTrustRootError(err),
	} {
		assert.Equal(t, codes.Unauthenticated, status.Code(mapped), name)
	}
}
