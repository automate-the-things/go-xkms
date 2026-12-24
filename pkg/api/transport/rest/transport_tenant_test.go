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

package rest

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// newTenantTestTransport creates a REST transport connected to an httptest
// server backed by real tenant handlers with a real barrier registry.
func newTenantTestTransport(t *testing.T) (*Transport, *httptest.Server) {
	t.Helper()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	base := storage.NewMemory()
	barrier, err := seal.NewBarrier(
		logger,
		base,
		seal.BarrierConfig{
			RootKeyPath:     "core/seal",
			PreferenceOrder: []seal.StrategyID{seal.StrategyPassphrase},
		},
		seal.NewSoftwareStrategy(),
	)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	creds := seal.MustCredentials(t.Context(), []byte("test-password"))
	defer creds.Secret.Destroy()
	if err := barrier.Initialize(ctx, creds); err != nil {
		t.Fatal(err)
	}

	registry, err := seal.NewBarrierRegistry(barrier)
	if err != nil {
		t.Fatal(err)
	}

	// Tenant CRUD and barrier operations route through the XKMS service's
	// composed TenantService (there is no barrier-registry-only fallback);
	// build a real go-qrdb TenantService over the same barrier registry the
	// handlers' tenantSealed() helper reads, so both paths agree.
	tenantSvc, err := seal.NewHardwareTenantService(barrier, registry, logger, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Initialize the global XKMS service backed by an in-memory software
	// backend and wire it with the TenantService. The §3.6 TenantBarrierInit
	// invariant (the server never generates a tenant secret) lives in the
	// service layer, so the REST handler delegates to xkms.Get(). Production
	// wires the identical registry to both the service and the handlers
	// (pkg/server/server.go); this mirrors it.
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	if err != nil {
		t.Fatal(err)
	}
	ks, err := xkms.New(&xkms.BackendConfig{
		Backend:     swBackend,
		CertStorage: storage.NewMemory(),
	})
	if err != nil {
		t.Fatal(err)
	}
	xkms.Reset()
	if err := xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"software": ks},
		DefaultBackend: "software",
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(xkms.Reset)
	svc, err := xkms.Get()
	if err != nil {
		t.Fatal(err)
	}
	svc.SetTenantService(tenantSvc)
	admins := testutil.NewFirstAdminUsers()
	svc.SetFirstAdminUsers(func() xkms.FirstAdminUserService { return admins })

	handlers, err := restapi.NewTenantHandlers(registry, svc)
	if err != nil {
		t.Fatal(err)
	}

	r := chi.NewRouter()
	r.Use(bindSystemCaller)

	// Health endpoint required by Connect().
	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(map[string]string{"status": "ok"}); err != nil {
			t.Logf("failed to encode health response: %v", err)
		}
	})

	r.Route("/api/v1/tenants", func(r chi.Router) {
		r.Post("/", handlers.CreateTenantHandler)
		r.Get("/", handlers.ListTenantsHandler)
		r.Get("/{tenantID}", handlers.GetTenantHandler)
		r.Delete("/{tenantID}", handlers.DeleteTenantHandler)
		r.Put("/{tenantID}/entitlements", handlers.UpdateTenantEntitlementsHandler)
		r.Put("/{tenantID}/quotas", handlers.UpdateTenantQuotasHandler)
	})

	server := httptest.NewServer(r)
	t.Cleanup(server.Close)

	tr, err := NewWithConfig(&transport.Config{
		Address:    server.URL,
		TLSEnabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := tr.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}

	return tr, server
}

func TestTransport_CreateTenant_Success(t *testing.T) {
	tr, _ := newTenantTestTransport(t)

	resp, err := tr.CreateTenant(context.Background(), &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		ID:   "acme-corp",
		Name: "Acme Corporation",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatal("expected non-nil response")
	}
}

func TestTransport_CreateTenant_MissingID(t *testing.T) {
	tr, _ := newTenantTestTransport(t)

	_, err := tr.CreateTenant(context.Background(), &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		Name: "No ID",
	})
	if err == nil {
		t.Fatal("expected error for missing tenant ID")
	}
}

func TestTransport_CreateTenant_MissingName(t *testing.T) {
	tr, _ := newTenantTestTransport(t)

	_, err := tr.CreateTenant(context.Background(), &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		ID: "no-name",
	})
	if err == nil {
		t.Fatal("expected error for missing tenant name")
	}
}

func TestTransport_CreateTenant_Duplicate(t *testing.T) {
	tr, _ := newTenantTestTransport(t)
	ctx := context.Background()

	_, err := tr.CreateTenant(ctx, &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		ID:   "dup-tenant",
		Name: "Duplicate",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = tr.CreateTenant(ctx, &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		ID:   "dup-tenant",
		Name: "Duplicate Again",
	})
	if err == nil {
		t.Fatal("expected error for duplicate tenant")
	}
}

// TestTransport_CreateTenant_WithoutFirstAdminRefused drives the SDK's REST
// create with no first admin: the server refuses it with the typed
// first-admin error, the client surfaces that text (test/integration/bootstrap
// asserts the same against a live xkmsd), and no tenant is left behind.
func TestTransport_CreateTenant_WithoutFirstAdminRefused(t *testing.T) {
	tr, _ := newTenantTestTransport(t)
	ctx := context.Background()

	_, err := tr.CreateTenant(ctx, &transport.CreateTenantRequest{ID: "no-admin", Name: "No Admin"})
	if err == nil {
		t.Fatal("expected a create without a first admin to be refused")
	}
	if !strings.Contains(err.Error(), "requires its first admin") {
		t.Fatalf("expected the first-admin refusal, got: %v", err)
	}
	if _, err := tr.GetTenant(ctx, "no-admin"); err == nil {
		t.Fatal("a refused create left the tenant behind")
	}
}

func TestTransport_GetTenant_Success(t *testing.T) {
	tr, _ := newTenantTestTransport(t)
	ctx := context.Background()

	_, err := tr.CreateTenant(ctx, &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		ID:   "get-tenant",
		Name: "Get Tenant",
	})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := tr.GetTenant(ctx, "get-tenant")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatal("expected non-nil response")
	}
}

func TestTransport_GetTenant_NotFound(t *testing.T) {
	tr, _ := newTenantTestTransport(t)

	_, err := tr.GetTenant(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent tenant")
	}
}

func TestTransport_ListTenants_Empty(t *testing.T) {
	tr, _ := newTenantTestTransport(t)

	resp, err := tr.ListTenants(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatal("expected non-nil response")
	}
}

func TestTransport_ListTenants_WithTenants(t *testing.T) {
	tr, _ := newTenantTestTransport(t)
	ctx := context.Background()

	_, err := tr.CreateTenant(ctx, &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		ID:   "list-tenant-1",
		Name: "Tenant One",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = tr.CreateTenant(ctx, &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		ID:   "list-tenant-2",
		Name: "Tenant Two",
	})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := tr.ListTenants(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatal("expected non-nil response")
	}
}

// TestTransport_DeleteTenant_Success is intentionally absent here: a
// prefix-isolated tenant's teardown (go-qrdb's DeleteTenant) needs a
// DatabaseLister / KeyspaceReclaimer / DEKShredder wired via
// tenant.TenantServiceOption to fully reclaim its keyspace, which needs a
// real embedded qrdb node. This in-memory unit test fixture (a bare
// TenantService over a memory-backed store, no node) deliberately does not
// stand that up. The success path is covered against a fake TenantServicer
// in pkg/xkms/servicer_tenant_delegation_test.go (TestDeleteTenant_Delegates);
// this file covers the not-found guard below.

func TestTransport_DeleteTenant_NotFound(t *testing.T) {
	tr, _ := newTenantTestTransport(t)

	err := tr.DeleteTenant(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent tenant")
	}
}

// TestTransport_TenantBarrierInit_Success is intentionally absent here:
// initializing a tenant's barrier provisions go-qrdb's pooled per-tenant
// storage (WithVolumePool / WithPerTenantRegistry), which needs real
// Pebble-backed pool infrastructure this in-memory unit test fixture
// deliberately does not stand up. The success path is covered against a
// fake TenantServicer in pkg/xkms/servicer_tenant_delegation_test.go
// (TestTenantBarrierInit_DelegatesWithStrategy); this file covers the
// not-found guard below.

// TestTransport_TenantBarrierUnseal_AlreadyUnsealed is intentionally absent
// here for the same reason as TenantBarrierInit's: it depends on a prior
// successful barrier init, which needs go-qrdb's pooled per-tenant storage.
// The idempotent already-unsealed short-circuit is covered against a fake
// TenantServicer in pkg/xkms/servicer_tenant_delegation_test.go
// (TestTenantBarrierUnseal_DelegatesKeyAndShare); this file covers the
// not-found guard below.

// TestCreateTenant_CollectionRootRequiresTrailingSlash and
// TestListTenants_CollectionRootRequiresTrailingSlash reproduce the
// production route collision CreateTenant/ListTenants's doc comments
// describe: pkg/api/rest/routes.go registers the tenant collection root at
// "/api/v1/tenants/" (with a trailing slash, permIf("POST", "/tenants/",
// ...) / permIf("GET", "/tenants/", ...)), consistently with every other
// collection-root route in that file ("/custodian/groups/", "/shares/",
// "/passwords/"). Any exact match registered at the bare "/api/v1/tenants"
// answers a no-slash request before the slash redirect can reach the tenant
// handler — silently, when it too returns 200 with a differently-shaped
// JSON body, as the ACME admin plane's tenant surface once did on xkmsd's
// unified listener.
//
// newTenantTestTransport's own server (above) cannot reproduce this: it
// mounts the tenant routes with chi's Route("/api/v1/tenants", ...)
// sub-router helper, whose "/" pattern matches the collection root with or
// without a trailing slash, unlike routes.go's flat, literal
// permIf-registered pattern. These two tests build a server that mirrors
// production instead: an exact, non-redirecting decoy handler at the bare
// "/api/v1/tenants" path (standing in for the admin module) alongside the
// real tenant handler at "/api/v1/tenants/" (standing in for routes.go),
// and assert the client reaches the real one.
func TestCreateTenant_CollectionRootRequiresTrailingSlash(t *testing.T) {
	r := chi.NewRouter()

	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	// Decoy: an unrelated handler claiming the exact, slash-less collection
	// path, the way the ACME admin plane's own "/api/v1/tenants" once did in
	// production. If CreateTenant ever regresses to the no-slash request
	// path, this is what would answer, and the test fails on the response
	// shape, not a connection error.
	r.Post("/api/v1/tenants", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":     "decoy-should-not-be-reached",
			"name":   "decoy",
			"status": "active",
		})
	})

	r.Post("/api/v1/tenants/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tenant": map[string]any{
				"id":   "real-tenant",
				"name": "Real Tenant",
			},
		})
	})

	server := httptest.NewServer(r)
	t.Cleanup(server.Close)

	tr, err := NewWithConfig(&transport.Config{Address: server.URL, TLSEnabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	resp, err := tr.CreateTenant(context.Background(), &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		ID:   "real-tenant",
		Name: "Real Tenant",
	})
	if err != nil {
		t.Fatalf("CreateTenant failed: %v", err)
	}
	if resp.Tenant.ID != "real-tenant" {
		t.Fatalf("CreateTenant reached the decoy collection-root handler instead of the real one: got ID %q", resp.Tenant.ID)
	}
	if resp.Tenant.Name != "Real Tenant" {
		t.Fatalf("CreateTenant reached the decoy collection-root handler instead of the real one: got Name %q", resp.Tenant.Name)
	}
}

func TestListTenants_CollectionRootRequiresTrailingSlash(t *testing.T) {
	r := chi.NewRouter()

	r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	// Decoy: see TestCreateTenant_CollectionRootRequiresTrailingSlash.
	r.Get("/api/v1/tenants", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{{"id": "decoy-should-not-be-reached"}},
			"total": 1,
		})
	})

	r.Get("/api/v1/tenants/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tenants": []map[string]any{{"id": "real-tenant"}},
			"pagination": map[string]any{
				"page": 1, "page_size": 1, "total": 1, "has_more": false,
			},
		})
	})

	server := httptest.NewServer(r)
	t.Cleanup(server.Close)

	tr, err := NewWithConfig(&transport.Config{Address: server.URL, TLSEnabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	resp, err := tr.ListTenants(context.Background())
	if err != nil {
		t.Fatalf("ListTenants failed: %v", err)
	}
	if len(resp.Tenants) != 1 || resp.Tenants[0].ID != "real-tenant" {
		t.Fatalf("ListTenants reached the decoy collection-root handler instead of the real one: got %+v", resp.Tenants)
	}
}
