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

package mcp

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestUnauthenticatedMapsToUnauthorized is #2664: a service refusal of a
// context with no identity is ErrCodeUnauthorized from the tenant and
// credential mappers, never an internal error.
func TestUnauthenticatedMapsToUnauthorized(t *testing.T) {
	err := fmt.Errorf("op: %w", auth.ErrUnauthenticated)
	for name, mapped := range map[string]error{
		"tenant":     mapTenantError(err, "op"),
		"credential": mapCredentialError(err),
	} {
		var opErr *KeyOpError
		require.True(t, errors.As(mapped, &opErr), name)
		assert.Equal(t, ErrCodeUnauthorized, opErr.Code, name)
	}
}
