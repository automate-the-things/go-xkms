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

package http

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
	pkgwebauthn "github.com/jeremyhahn/go-xkms/pkg/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	handlerTestTenant       = "tenant-b"
	handlerTestBrokenTenant = "lookup-fails"
)

func newHandlerTestService(t *testing.T, tenantID string) *pkgwebauthn.Service {
	t.Helper()
	stores := webauthntest.NewStores(t)
	svc, err := pkgwebauthn.NewService(pkgwebauthn.ServiceParams{
		Config: &pkgwebauthn.Config{
			RPID:                    "example.com",
			RPDisplayName:           "Example",
			RPOrigins:               []string{"https://example.com"},
			AllowPublicRegistration: openRegistration(),
		},
		UserStore:       stores.Users,
		SessionStore:    pkgwebauthn.NewMemorySessionStore(),
		CredentialStore: stores.Credentials,
		TenantID:        tenantID,
	})
	require.NoError(t, err)
	return svc
}

// newTenantHandler returns a handler routed over tenant-b (known), any other
// tenant (unknown, a decoy) and lookup-fails (the tenant lookup errors).
func newTenantHandler(t *testing.T) (*Handler, *pkgwebauthn.TenantRouter) {
	t.Helper()
	system := newHandlerTestService(t, "system")
	router, err := pkgwebauthn.NewTenantRouter(pkgwebauthn.TenantRouterParams{
		SystemTenant: "system",
		System:       system,
		TenantExists: func(_ context.Context, tenantID string) (bool, error) {
			if tenantID == handlerTestBrokenTenant {
				return false, errors.New("tenant lookup unavailable")
			}
			return tenantID == handlerTestTenant, nil
		},
		Build: func(tenantID string) (*pkgwebauthn.Service, error) {
			return newHandlerTestService(t, tenantID), nil
		},
	})
	require.NoError(t, err)
	h := NewHandler(system)
	assert.Same(t, h, h.WithTenants(router), "WithTenants returns the handler for chaining")
	return h, router
}

// assertionBody returns an assertion response that parses (client data, an
// authenticator data block for example.com, a signature and a user handle)
// and that no session matches. It is built at run time so the source holds
// no encoded blob.
func assertionBody(t *testing.T) string {
	t.Helper()
	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   base64.RawURLEncoding.EncodeToString([]byte("challenge")),
		"origin":      "https://example.com",
		"crossOrigin": false,
	})
	require.NoError(t, err)
	rpIDHash := sha256.Sum256([]byte("example.com"))
	// rpIdHash, flags (user present + verified) and a zero sign count.
	authData := make([]byte, 0, len(rpIDHash)+5)
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, 0x05, 0, 0, 0, 0)
	enc := base64.RawURLEncoding.EncodeToString
	body, err := json.Marshal(map[string]any{
		"id":    enc([]byte("test-cred-id")),
		"rawId": enc([]byte("test-cred-id")),
		"type":  "public-key",
		"response": map[string]string{
			"clientDataJSON":    enc(clientData),
			"authenticatorData": enc(authData),
			"signature":         enc([]byte("not a signature")),
			"userHandle":        enc([]byte("user-handle")),
		},
	})
	require.NoError(t, err)
	return string(body)
}

func beginLogin(h *Handler, body string, header string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/login/begin", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if header != "" {
		req.Header.Set(HeaderTenantID, header)
	}
	rec := httptest.NewRecorder()
	h.BeginLogin(rec, req)
	return rec
}

// TestHandler_BeginLogin_TenantRouting verifies a login begins at the tenant
// the body or the header names, an unknown tenant still gets a ceremony (the
// decoy), and a failing tenant lookup is an error, not a login elsewhere.
func TestHandler_BeginLogin_TenantRouting(t *testing.T) {
	h, _ := newTenantHandler(t)

	for name, tc := range map[string]struct{ body, header string }{
		"body names a known tenant":    {body: `{"tenant_id":"` + handlerTestTenant + `"}`},
		"header names a known tenant":  {body: `{}`, header: handlerTestTenant},
		"unknown tenant gets a decoy":  {body: `{"tenant_id":"ghost"}`},
		"no tenant reaches the system": {body: `{}`},
	} {
		t.Run(name, func(t *testing.T) {
			rec := beginLogin(h, tc.body, tc.header)
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.NotEmpty(t, rec.Header().Get(HeaderSessionID))
		})
	}

	rec := beginLogin(h, `{"tenant_id":"`+handlerTestBrokenTenant+`"}`, "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Empty(t, rec.Header().Get(HeaderSessionID))
}

// TestHandler_FinishLogin_TenantRouting verifies the finish reaches the
// tenant the header names: an unknown session there is an invalid session,
// and a failing tenant lookup is an error.
func TestHandler_FinishLogin_TenantRouting(t *testing.T) {
	h, _ := newTenantHandler(t)
	body := assertionBody(t)
	finish := func(tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/login/finish", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(HeaderSessionID, "no-such-session")
		req.Header.Set(HeaderTenantID, tenant)
		rec := httptest.NewRecorder()
		h.FinishLogin(rec, req)
		return rec
	}

	rec := finish(handlerTestTenant)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), ErrorCodeInvalidSession)

	rec = finish(handlerTestBrokenTenant)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
}

// TestHandler_EnrolService_PicksTheEnrollingTenant verifies a credential is
// enrolled at the identity's tenant, else at the X-Tenant-Id header's, else
// at the system relying party, and the handler's own service when no tenants
// are routed.
func TestHandler_EnrolService_PicksTheEnrollingTenant(t *testing.T) {
	plain := newTestHandler(t)
	req := httptest.NewRequest(http.MethodPost, "/registration/finish", nil)
	req.Header.Set(HeaderTenantID, handlerTestTenant)
	svc, err := plain.enrolService(req)
	require.NoError(t, err)
	assert.Same(t, plain.service, svc, "without a router the handler's service enrols")

	h, router := newTenantHandler(t)
	tenantSvc, err := router.For(context.Background(), handlerTestTenant)
	require.NoError(t, err)

	req = httptest.NewRequest(http.MethodPost, "/registration/finish", nil)
	req = req.WithContext(auth.WithIdentity(req.Context(), &auth.Identity{TenantID: handlerTestTenant}))
	svc, err = h.enrolService(req)
	require.NoError(t, err)
	assert.Same(t, tenantSvc, svc, "an identity enrols at its own tenant")

	req = httptest.NewRequest(http.MethodPost, "/registration/finish", nil)
	req.Header.Set(HeaderTenantID, handlerTestTenant)
	svc, err = h.enrolService(req)
	require.NoError(t, err)
	assert.Same(t, tenantSvc, svc, "the header's tenant enrols when there is no identity")

	req = httptest.NewRequest(http.MethodPost, "/registration/finish", nil)
	svc, err = h.enrolService(req)
	require.NoError(t, err)
	assert.Same(t, router.System(), svc, "no identity and no header enrols at the system RP")

	req = httptest.NewRequest(http.MethodPost, "/registration/finish", nil)
	req.Header.Set(HeaderTenantID, handlerTestBrokenTenant)
	_, err = h.enrolService(req)
	assert.Error(t, err)
}

// TestHandler_BeginLogin_NoRouterRefusesNamedTenant pins that a handler
// without a tenant router never answers a login naming another tenant
// with the system relying party: the tenant in the body or the header is
// refused, and only the system tenant (or no tenant) reaches the RP.
func TestHandler_BeginLogin_NoRouterRefusesNamedTenant(t *testing.T) {
	h := NewHandler(newHandlerTestService(t, "system"))

	rec := beginLogin(h, `{"tenant_id":"`+handlerTestTenant+`"}`, "")
	assert.Equal(t, http.StatusBadRequest, rec.Code, "body tenant without a router: %s", rec.Body.String())
	assert.Empty(t, rec.Header().Get(HeaderSessionID), "no ceremony starts for an unrouted tenant")

	rec = beginLogin(h, "", handlerTestTenant)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "header tenant without a router: %s", rec.Body.String())
	assert.Empty(t, rec.Header().Get(HeaderSessionID), "no ceremony starts for an unrouted tenant")

	rec = beginLogin(h, `{"tenant_id":"system"}`, "")
	assert.Equal(t, http.StatusOK, rec.Code, "the installed RP's own tenant: %s", rec.Body.String())

	rec = beginLogin(h, "", "")
	assert.Equal(t, http.StatusOK, rec.Code, "no tenant named: %s", rec.Body.String())
}

// Public registration creates an account in the relying party that answers
// it. It is the system RP's, so a request a tenant's host maps, or that names
// a non-system tenant, is refused rather than creating the account in the
// system tenant.
func TestHandler_BeginRegistration_RefusesTenantRequests(t *testing.T) {
	stores := webauthntest.NewStores(t)
	system, err := pkgwebauthn.NewService(pkgwebauthn.ServiceParams{
		Config: &pkgwebauthn.Config{
			RPID:                    "example.com",
			RPDisplayName:           "Example",
			RPOrigins:               []string{"https://example.com", "https://acme.example.com"},
			TenantHosts:             map[string]string{"acme.example.com": handlerTestTenant},
			AllowPublicRegistration: openRegistration(),
		},
		UserStore:       stores.Users,
		SessionStore:    pkgwebauthn.NewMemorySessionStore(),
		CredentialStore: stores.Credentials,
		TenantID:        "system",
	})
	require.NoError(t, err)

	begin := func(h *Handler, host, header, email string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/register/begin", strings.NewReader(`{"email":"`+email+`"}`))
		req.Host = host
		if header != "" {
			req.Header.Set(HeaderTenantID, header)
		}
		rec := httptest.NewRecorder()
		h.BeginRegistration(rec, req)
		return rec
	}

	for _, name := range []string{"no router", "with router"} {
		t.Run(name, func(t *testing.T) {
			h := NewHandler(system)
			if name == "with router" {
				router, err := pkgwebauthn.NewTenantRouter(pkgwebauthn.TenantRouterParams{
					SystemTenant: "system",
					System:       system,
					TenantExists: func(_ context.Context, tenantID string) (bool, error) {
						return tenantID == handlerTestTenant, nil
					},
					Build: func(tenantID string) (*pkgwebauthn.Service, error) {
						return newHandlerTestService(t, tenantID), nil
					},
				})
				require.NoError(t, err)
				h.WithTenants(router)
			}

			rec := begin(h, "acme.example.com", "", "host-"+name+"@example.com")
			assert.Equal(t, http.StatusBadRequest, rec.Code, "tenant-mapped host: %s", rec.Body.String())
			assert.Empty(t, rec.Header().Get(HeaderSessionID), "no ceremony starts on a tenant host")

			rec = begin(h, "example.com", handlerTestTenant, "header-"+name+"@example.com")
			assert.Equal(t, http.StatusBadRequest, rec.Code, "named tenant: %s", rec.Body.String())
			assert.Empty(t, rec.Header().Get(HeaderSessionID), "no ceremony starts for a named tenant")

			rec = begin(h, "example.com", "system", "system-"+name+"@example.com")
			assert.Equal(t, http.StatusOK, rec.Code, "the system tenant: %s", rec.Body.String())

			rec = begin(h, "example.com", "", "plain-"+name+"@example.com")
			assert.Equal(t, http.StatusOK, rec.Code, "no tenant: %s", rec.Body.String())
		})
	}
}
