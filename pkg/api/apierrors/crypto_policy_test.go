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
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestCryptoPolicySentinelClasses classifies the crypto policy verbs'
// errors, bare and wrapped: a class change without a caller identity is
// unauthenticated, never internal.
func TestCryptoPolicySentinelClasses(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want Class
	}{
		{"unauthenticated", auth.ErrUnauthenticated, ClassUnauthenticated},
		{"class change without a caller", fmt.Errorf("crypto policy: %w", auth.ErrUnauthenticated), ClassUnauthenticated},
		{"not configured", fmt.Errorf("crypto policy: %w", xkms.ErrNotConfigured), ClassUnavailable},
		{"nil request", xkms.ErrNilRequest, ClassInvalidArgument},
		{"invalid policy", fmt.Errorf("set: %w", xkms.ErrInvalidCryptoPolicy), ClassInvalidArgument},
		{"stale revision", fmt.Errorf("set: %w", policystore.ErrRevisionConflict), ClassFailedPrecondition},
		{"another tenant", qrdbsdk.ErrTenantMissing, ClassNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ClassOf(CryptoPolicySentinelClasses, tt.err)
			assert.True(t, ok)
			assert.Equal(t, tt.want, got)
		})
	}

	_, ok := ClassOf(CryptoPolicySentinelClasses, errors.New("disk on fire"))
	assert.False(t, ok, "an unknown error stays unclassified (internal)")
}
