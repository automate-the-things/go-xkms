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

// handlers_bootstrap_test.go covers the read-only trust-bootstrap listener
// key endpoint (go-xkms#632): the success pass-through and the "not enabled"
// failure mode. Permission enforcement itself (bootstrap:read, admin-only) is
// exercised at the RBAC-middleware and apimodule-scope layers, not here — see
// pkg/apimodule's TestModuleDeclaresOnlyItsOwnScopes and the REST route table
// in routes.go, which gates GET /api/v1/bootstrap/keys on that permission.
package rest

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// stubBootstrapService returns a canned response or error.
type stubBootstrapService struct {
	resp *transport.BootstrapListenerKeysResponse
	err  error
}

func (s *stubBootstrapService) BootstrapListenerKeys(_ context.Context) (*transport.BootstrapListenerKeysResponse, error) {
	return s.resp, s.err
}

func showBootstrapKeys(t *testing.T, svc bootstrapServicer) *httptest.ResponseRecorder {
	t.Helper()
	h := NewBootstrapHandlers(svc, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/bootstrap/keys", nil)
	rec := httptest.NewRecorder()
	h.ShowKeysHandler(rec, req)
	return rec
}

// TestBootstrapShowKeys_Success proves the servicer's response is returned
// verbatim as JSON.
func TestBootstrapShowKeys_Success(t *testing.T) {
	svc := &stubBootstrapService{resp: &transport.BootstrapListenerKeysResponse{
		NoisePublicKey: "aa",
	}}

	rec := showBootstrapKeys(t, svc)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"noise_public_key":"aa"`)
}

// TestBootstrapShowKeys_NotEnabled proves the typed "not enabled" error maps
// to 503, not a generic 500 — the same deployment-shape-not-caller-mistake
// treatment ErrAuditNotConfigured gets.
func TestBootstrapShowKeys_NotEnabled(t *testing.T) {
	svc := &stubBootstrapService{err: xkms.ErrBootstrapListenerNotEnabled}

	rec := showBootstrapKeys(t, svc)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestBootstrapShowKeys_UnexpectedError proves an error the handler does not
// specifically recognize still fails closed rather than leaking detail.
func TestBootstrapShowKeys_UnexpectedError(t *testing.T) {
	svc := &stubBootstrapService{err: assert.AnError}

	rec := showBootstrapKeys(t, svc)

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
}

// TestBootstrapShowKeys_FailureStatus is #2664: a call the service refuses for
// carrying no identity is the caller's error, 401 with nothing logged, while a
// listener that is not enabled stays 503 and any other failure stays 500 and is
// logged as a server failure.
func TestBootstrapShowKeys_FailureStatus(t *testing.T) {
	const failureLog = "bootstrap listener keys failed"
	tests := []struct {
		name   string
		err    error
		status int
		logged bool
	}{
		{"no caller identity", fmt.Errorf("bootstrap listener keys: %w", auth.ErrUnauthenticated), http.StatusUnauthorized, false},
		{"listener not enabled", xkms.ErrBootstrapListenerNotEnabled, http.StatusServiceUnavailable, false},
		{"other failure", assert.AnError, http.StatusInternalServerError, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			h := NewBootstrapHandlers(&stubBootstrapService{err: tt.err}, slog.New(slog.NewTextHandler(&logs, nil)))
			rec := httptest.NewRecorder()

			h.ShowKeysHandler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/bootstrap/keys", nil))

			assert.Equal(t, tt.status, rec.Code)
			if tt.logged {
				assert.Contains(t, logs.String(), failureLog)
			} else {
				assert.Empty(t, logs.String())
			}
		})
	}
}
