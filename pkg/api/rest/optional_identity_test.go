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

package rest

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/barriertest"
)

// disabledUserAuthenticator refuses every request as an authenticator
// refuses a disabled account or a revoked session.
type disabledUserAuthenticator struct{ rejectingAuthenticator }

func (disabledUserAuthenticator) AuthenticateHTTP(*http.Request) (*auth.Identity, error) {
	return nil, auth.ErrUserDisabled
}

// TestOptionalIdentity_AttachesOnlyAnAuthenticatedCaller proves the public
// discovery route sees the identity of a request that authenticates, and
// serves one that does not without an identity instead of refusing it. An
// identity the authenticator refuses as disabled or revoked, or whose tenant
// the tenant gate does not know, is served as anonymous: no allowed set.
func TestOptionalIdentity_AttachesOnlyAnAuthenticatedCaller(t *testing.T) {
	registry := barriertest.NewRegistry(t)
	barriertest.RegisterTenant(t, registry, "tenant-a")
	var seen *auth.Identity
	var seenBarrier bool
	next := func(w http.ResponseWriter, r *http.Request) {
		seen = auth.GetIdentity(r.Context())
		seenBarrier = auth.GetTenantBarrier(r.Context()) != nil
		w.WriteHeader(http.StatusOK)
	}

	for _, tc := range []struct {
		name        string
		server      *Server
		wantTenant  string
		wantNone    bool
		wantBarrier bool
	}{
		{name: "authenticated", server: &Server{authenticator: tenantScopedAuthenticator{tenantID: "tenant-a"}}, wantTenant: "tenant-a"},
		{name: "refused", server: &Server{authenticator: rejectingAuthenticator{}}, wantNone: true},
		{name: "no authenticator", server: &Server{}, wantNone: true},
		{name: "disabled or revoked", server: &Server{authenticator: disabledUserAuthenticator{}, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, wantNone: true},
		{name: "unknown tenant", server: &Server{authenticator: tenantScopedAuthenticator{tenantID: "tenant-gone"}, barrierRegistry: registry, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, wantNone: true},
		{name: "registered tenant", server: &Server{authenticator: tenantScopedAuthenticator{tenantID: "tenant-a"}, barrierRegistry: registry}, wantTenant: "tenant-a", wantBarrier: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen, seenBarrier = nil, false
			rec := httptest.NewRecorder()
			tc.server.optionalIdentity(next)(rec, httptest.NewRequest(http.MethodGet, "/api/v1/algorithms", nil))
			assert.Equal(t, http.StatusOK, rec.Code)
			if tc.wantNone {
				assert.Nil(t, seen)
				return
			}
			require.NotNil(t, seen)
			assert.Equal(t, tc.wantTenant, seen.TenantID)
			assert.Equal(t, tc.wantBarrier, seenBarrier)
		})
	}
}
