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
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestInvokeMethod_NoIdentityIsUnauthorized walks every dispatchable method
// that is not public and calls it with a context that carries no identity:
// with RBAC on or off the call answers ErrCodeUnauthorized before any
// handler runs. The server holds no XKMS service, so a handler that ran
// would fail with another code.
func TestInvokeMethod_NoIdentityIsUnauthorized(t *testing.T) {
	methods := make([]string, 0, len(rpcMethods))
	for method, entry := range rpcMethods {
		if !entry.public() {
			methods = append(methods, method)
		}
	}
	sort.Strings(methods)
	require.NotEmpty(t, methods)

	for _, rbac := range []bool{false, true} {
		s := &Server{
			rbacEnabled: rbac,
			authorizer:  auth.NewAuthorizer(nil),
			logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		for _, method := range methods {
			t.Run(fmt.Sprintf("rbac=%t/%s", rbac, method), func(t *testing.T) {
				_, err := s.InvokeMethod(context.Background(), method, []byte("{}"))
				requireCode(t, err, ErrCodeUnauthorized)
				assert.ErrorIs(t, err, auth.ErrUnauthenticated)
			})
		}
	}
}

// TestUnauthenticatedError_Table proves the transport's one mapper answers
// ErrCodeUnauthorized for a missing identity however a handler classified
// or wrapped it, and leaves every other error as it was.
func TestUnauthenticatedError_Table(t *testing.T) {
	other := &KeyOpError{Code: ErrCodeInvalidParams, Err: errors.New("bad")}
	cases := []struct {
		name string
		in   error
		want int
	}{
		{"bare", auth.ErrUnauthenticated, ErrCodeUnauthorized},
		{"wrapped", fmt.Errorf("list passwords: %w", auth.ErrUnauthenticated), ErrCodeUnauthorized},
		{"classified as internal", &KeyOpError{Code: ErrCodeInternalError, Err: auth.ErrUnauthenticated}, ErrCodeUnauthorized},
		{"classified as not supported", &KeyOpError{Code: ErrCodeMethodNotFound, Err: fmt.Errorf("%w: %w", xkms.ErrOperationNotSupported, auth.ErrUnauthenticated)}, ErrCodeUnauthorized},
		{"other error", other, ErrCodeInvalidParams},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireCode(t, unauthenticatedError(tc.in), tc.want)
		})
	}
	assert.NoError(t, unauthenticatedError(nil))
	assert.Same(t, other, unauthenticatedError(other), "another error passes unchanged")
}

// TestUnauthenticatedError_KeepsTheOriginalBehindGenericText proves the
// refusal carries the handler's error in its chain while the client is told
// only that authentication is required.
func TestUnauthenticatedError_KeepsTheOriginalBehindGenericText(t *testing.T) {
	original := fmt.Errorf("open store /var/lib/xkms: %w", auth.ErrUnauthenticated)

	err := unauthenticatedError(original)
	assert.ErrorIs(t, err, original)
	assert.ErrorIs(t, err, auth.ErrUnauthenticated)

	code, message := ClientError(err)
	assert.Equal(t, ErrCodeUnauthorized, code)
	assert.Equal(t, auth.ErrUnauthenticated.Error(), message)
}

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
