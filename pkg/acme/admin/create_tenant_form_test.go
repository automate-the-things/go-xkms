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

package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// createTenantFormBody is the body the admin app's Create Tenant form posts.
// The app's own test (create-tenant.test.ts beside it) submits the form's
// values through the app's API client and checks that this is what it sends.
const createTenantFormBody = "../web/packages/admin/test/create-tenant-body.json"

// readCreateTenantForm returns createTenantFormBody as sent and decoded.
func readCreateTenantForm(t *testing.T) (raw []byte, fields map[string]string) {
	t.Helper()
	raw, err := os.ReadFile(createTenantFormBody)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &fields))
	return raw, fields
}

// coreTenantRoutes serves the core tenant routes, the ones the form's POST
// /api/v1/tenants/ reaches on xkmsd, over a go-qrdb tenant service.
func coreTenantRoutes(t *testing.T) http.Handler {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	barrier, err := seal.NewBarrier(logger, storage.NewMemory(), seal.BarrierConfig{
		RootKeyPath:     "core/seal",
		PreferenceOrder: []seal.StrategyID{seal.StrategyPassphrase},
	}, seal.NewSoftwareStrategy())
	require.NoError(t, err)
	creds := seal.MustCredentials(t.Context(), []byte("test-password"))
	defer creds.Secret.Destroy()
	require.NoError(t, barrier.Initialize(t.Context(), creds))
	registry, err := seal.NewBarrierRegistry(barrier)
	require.NoError(t, err)
	tenants, err := seal.NewHardwareTenantService(barrier, registry, logger, nil)
	require.NoError(t, err)

	xkms.Reset()
	t.Cleanup(func() { xkms.Reset() })
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"mem": xkmsmocks.NewMockKeyStore()},
		DefaultBackend: "mem",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	svc.SetTenantService(tenants)
	admins := testutil.NewFirstAdminUsers()
	svc.SetFirstAdminUsers(func() xkms.FirstAdminUserService { return admins })

	handlers, err := rest.NewTenantHandlers(registry, svc)
	require.NoError(t, err)
	router := chi.NewRouter()
	router.Post("/api/v1/tenants/", handlers.CreateTenantHandler)
	router.Get("/api/v1/tenants/{tenantID}", handlers.GetTenantHandler)
	return router
}

// serveTenantRequest sends one request to h and returns the recorded answer.
func serveTenantRequest(t *testing.T, h http.Handler, method, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestCreateTenantForm_CreatesTenant posts the form's body to the create
// handler and finds the new tenant.
func TestCreateTenantForm_CreatesTenant(t *testing.T) {
	routes := coreTenantRoutes(t)
	raw, form := readCreateTenantForm(t)

	rec := serveTenantRequest(t, routes, http.MethodPost, "/api/v1/tenants/", raw)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	rec = serveTenantRequest(t, routes, http.MethodGet, "/api/v1/tenants/"+form["id"], nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got struct {
		Tenant TenantInfo `json:"tenant"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, form["id"], got.Tenant.ID)
	assert.Equal(t, form["name"], got.Tenant.Name)
}

// TestCreateTenantForm_CreatesTenantInAdminService gives the form's body to
// the ACME admin service, which the gRPC and MCP listeners create through.
func TestCreateTenantForm_CreatesTenantInAdminService(t *testing.T) {
	raw, form := readCreateTenantForm(t)
	var req CreateTenantRequest
	require.NoError(t, json.Unmarshal(raw, &req))

	svc := mustTenantAwareAdminService(t, nil, nil, nil, slog.New(slog.DiscardHandler), "1.0.0")
	svc.SetTenantService(newFakeTenantServicer())
	_, err := svc.CreateTenant(context.Background(), req)
	require.NoError(t, err)
	got, err := svc.GetTenant(context.Background(), form["id"])
	require.NoError(t, err)
	assert.Equal(t, form["name"], got.Name)
}

// TestCreateTenantForm_IDAndNameAloneRefused posts the body the form sent
// before it asked for the first admin: the create handler refuses it.
func TestCreateTenantForm_IDAndNameAloneRefused(t *testing.T) {
	routes := coreTenantRoutes(t)
	_, form := readCreateTenantForm(t)
	raw, err := json.Marshal(map[string]string{"id": form["id"], "name": form["name"]})
	require.NoError(t, err)

	rec := serveTenantRequest(t, routes, http.MethodPost, "/api/v1/tenants/", raw)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "requires its first admin's username")

	rec = serveTenantRequest(t, routes, http.MethodGet, "/api/v1/tenants/"+form["id"], nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// TestCreateTenantForm_RefusalNamesField checks that the reason the form
// shows for a refused create names the field to correct, in the words of the
// field's label, and that no tenant is left.
func TestCreateTenantForm_RefusalNamesField(t *testing.T) {
	routes := coreTenantRoutes(t)
	for name, tc := range map[string]struct{ field, value, reason string }{
		"no username":           {"admin_username", "", "first admin's username"},
		"no fingerprint":        {"admin_key_fingerprint", "", "first admin's key fingerprint"},
		"malformed fingerprint": {"admin_key_fingerprint", "not-hex", "first admin's key fingerprint as 64 hex characters"},
	} {
		t.Run(name, func(t *testing.T) {
			_, form := readCreateTenantForm(t)
			require.Contains(t, form, tc.field, "the form sends the field")
			form[tc.field] = tc.value
			raw, err := json.Marshal(form)
			require.NoError(t, err)

			rec := serveTenantRequest(t, routes, http.MethodPost, "/api/v1/tenants/", raw)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			var refusal struct {
				Error string `json:"error"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &refusal))
			assert.Contains(t, refusal.Error, tc.reason)

			rec = serveTenantRequest(t, routes, http.MethodGet, "/api/v1/tenants/"+form["id"], nil)
			assert.Equal(t, http.StatusNotFound, rec.Code)
		})
	}
}
