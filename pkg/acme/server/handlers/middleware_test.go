//go:build codec_json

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

package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
)

// mockTenantDAO implements GenericDAO[*entities.Tenant] for testing
type mockTenantDAO struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
	tenants map[string]*entities.Tenant
}

func newMockTenantDAO() *mockTenantDAO {
	return &mockTenantDAO{
		tenants: make(map[string]*entities.Tenant),
	}
}

func (m *mockTenantDAO) Save(ctx context.Context, tenant *entities.Tenant) error {
	m.tenants[tenant.ID] = tenant
	return nil
}

func (m *mockTenantDAO) Get(ctx context.Context, id uint64) (*entities.Tenant, error) {
	for _, t := range m.tenants {
		if t.EntityID() == id {
			return t, nil
		}
	}
	return nil, ErrTenantNotFound
}

func (m *mockTenantDAO) QueryOneByIndex(ctx context.Context, fieldName string, value interface{}) (*entities.Tenant, error) {
	if fieldName == "ID" {
		if id, ok := value.(string); ok {
			if tenant, found := m.tenants[id]; found {
				return tenant, nil
			}
		}
	}
	return nil, ErrTenantNotFound
}

func (m *mockTenantDAO) Delete(ctx context.Context, entity *entities.Tenant) error {
	delete(m.tenants, entity.ID)
	return nil
}

// mockTenantAwareFactory implements TenantAwareFactory for testing
type mockTenantAwareFactory struct {
	storage.Factory
	tenantDAO *mockTenantDAO
	tenantID  string
}

func newMockTenantAwareFactory() *mockTenantAwareFactory {
	return &mockTenantAwareFactory{
		tenantDAO: newMockTenantDAO(),
	}
}

func (f *mockTenantAwareFactory) TenantDAO() (qrdbsdk.GenericDAO[*entities.Tenant], error) {
	return f.tenantDAO, nil
}

func (f *mockTenantAwareFactory) ForTenant(tenantID string) (storage.Factory, error) {
	return &mockTenantAwareFactory{
		tenantDAO: f.tenantDAO,
		tenantID:  tenantID,
	}, nil
}

func (f *mockTenantAwareFactory) GetTenantID() string {
	return f.tenantID
}

func TestDefaultTenantExtractor(t *testing.T) {
	tests := []struct {
		name     string
		header   string
		expected string
	}{
		{
			name:     "extracts tenant from header",
			header:   "tenant1",
			expected: "tenant1",
		},
		{
			name:     "returns empty when no header",
			header:   "",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
			if tt.header != "" {
				req.Header.Set(TenantHeader, tt.header)
			}

			result := DefaultTenantExtractor(req)
			if result != tt.expected {
				t.Errorf("DefaultTenantExtractor() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestSubdomainTenantExtractor(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		expected string
	}{
		{
			name:     "extracts tenant from subdomain",
			host:     "tenant1.acme.example.com",
			expected: "tenant1",
		},
		{
			name:     "extracts tenant with port",
			host:     "tenant1.acme.example.com:8443",
			expected: "tenant1",
		},
		{
			name:     "returns empty for two-part domain",
			host:     "acme.com",
			expected: "",
		},
		{
			name:     "returns empty for single part",
			host:     "localhost",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
			req.Host = tt.host

			result := SubdomainTenantExtractor(req)
			if result != tt.expected {
				t.Errorf("SubdomainTenantExtractor() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestSubdomainTenantExtractor_IP verifies that a request sent to an address
// names no tenant: the first number of an IPv4 address is not a subdomain.
func TestSubdomainTenantExtractor_IP(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		expected string
	}{
		{name: "IPv4", host: "192.0.2.1"},
		{name: "IPv4 with port", host: "192.0.2.1:8443"},
		{name: "IPv4 with trailing dot", host: "192.0.2.1."},
		{name: "IPv6", host: "[2001:db8::1]"},
		{name: "IPv6 with port", host: "[2001:db8::1]:8443"},
		{name: "IPv4-mapped IPv6", host: "[::ffff:192.0.2.1]"},
		{name: "IPv4-mapped IPv6 with port", host: "[::ffff:192.0.2.1]:8443"},
		{name: "IPv4-mapped IPv6 without brackets", host: "::ffff:192.0.2.1"},
		{name: "IPv6 with a dotted zone", host: "[fe80::1%eth0.100.200]:8443"},
		{name: "fully qualified two-part domain", host: "acme.com."},
		{name: "numeric tenant label", host: "192.acme.example.com:8443", expected: "192"},
		{name: "fully qualified tenant name", host: "tenant1.acme.example.com.:8443", expected: "tenant1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
			req.Host = tt.host

			if got := SubdomainTenantExtractor(req); got != tt.expected {
				t.Errorf("SubdomainTenantExtractor(%q) = %q, want %q", tt.host, got, tt.expected)
			}
		})
	}
}

// TestTenantMiddleware_StorageError verifies that only an absent tenant is
// answered as unknown. A store that fails says nothing about the tenant, so
// the request gets a server error, and in no case reaches the handler.
func TestTenantMiddleware_StorageError(t *testing.T) {
	tests := []struct {
		name       string
		getErr     error
		wantStatus int
		wantDetail string
	}{
		{
			name:       "store fault",
			getErr:     errors.New("storage: connection to 10.0.0.7 refused"),
			wantStatus: http.StatusInternalServerError,
			wantDetail: "Failed to validate tenant",
		},
		{
			name:       "tenant absent in the store",
			getErr:     fmt.Errorf("get tenant: %w", qrdbsdk.DAONotFoundError{EntityType: "tenants", ID: 7}),
			wantStatus: http.StatusUnauthorized,
			wantDetail: "Unknown tenant",
		},
		{
			name:       "tenant not found",
			getErr:     ErrTenantNotFound,
			wantStatus: http.StatusUnauthorized,
			wantDetail: "Unknown tenant",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			factory := newTestTenantAwareFactory()
			factory.tenantDAO.getError = tt.getErr
			mw := NewTenantMiddleware(&TenantMiddlewareConfig{
				StorageFactory: factory,
				Logger:         slog.New(slog.DiscardHandler),
				ValidateTenant: true,
			})

			reached := false
			handler := mw.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				reached = true
			}))
			req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
			req.Header.Set(TenantHeader, "tenant1")
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if rr.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rr.Code, tt.wantStatus)
			}
			if body := rr.Body.String(); !strings.Contains(body, tt.wantDetail) {
				t.Errorf("body = %q, want it to contain %q", body, tt.wantDetail)
			}
			if strings.Contains(rr.Body.String(), tt.getErr.Error()) {
				t.Error("the response must not carry the store's error text")
			}
			if reached {
				t.Error("a request whose tenant was not validated must not reach the handler")
			}
		})
	}
}

// TestTenantMiddleware_DefaultLogger verifies that a configuration without a
// logger serves requests, on the refusing and on the passing path, and that
// the constructor leaves the caller's configuration as it was.
func TestTenantMiddleware_DefaultLogger(t *testing.T) {
	config := &TenantMiddlewareConfig{RequireTenant: true}
	handler := NewTenantMiddleware(config).Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	for tenant, want := range map[string]int{
		"":        http.StatusUnauthorized,
		"tenant1": http.StatusNoContent,
	} {
		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		if tenant != "" {
			req.Header.Set(TenantHeader, tenant)
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != want {
			t.Errorf("tenant %q: status = %d, want %d", tenant, rr.Code, want)
		}
	}

	if config.Logger != nil || config.TenantExtractor != nil {
		t.Error("NewTenantMiddleware must not change the caller's configuration")
	}
}

func TestPathTenantExtractor(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		expected string
	}{
		{
			name:     "extracts tenant from path",
			path:     "/tenant1/acme/directory",
			expected: "tenant1",
		},
		{
			name:     "returns empty for acme path",
			path:     "/acme/directory",
			expected: "",
		},
		{
			name:     "returns empty for root",
			path:     "/",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)

			result := PathTenantExtractor(req)
			if result != tt.expected {
				t.Errorf("PathTenantExtractor() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestTenantMiddleware_Basic(t *testing.T) {
	logger := slog.Default()
	factory := newMockTenantAwareFactory()

	middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
		StorageFactory: factory,
		Logger:         logger,
	})

	// Handler that checks tenant context
	var capturedTenant string
	handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedTenant = TenantFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("sets tenant from header", func(t *testing.T) {
		capturedTenant = ""
		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "tenant1")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if capturedTenant != "tenant1" {
			t.Errorf("expected tenant 'tenant1', got '%s'", capturedTenant)
		}
		if rr.Code != http.StatusOK {
			t.Errorf("expected status %d, got %d", http.StatusOK, rr.Code)
		}
	})

	t.Run("proceeds without tenant when not required", func(t *testing.T) {
		capturedTenant = ""
		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if capturedTenant != "" {
			t.Errorf("expected empty tenant, got '%s'", capturedTenant)
		}
		if rr.Code != http.StatusOK {
			t.Errorf("expected status %d, got %d", http.StatusOK, rr.Code)
		}
	})
}

func TestTenantMiddleware_RequireTenant(t *testing.T) {
	logger := slog.Default()
	factory := newMockTenantAwareFactory()

	middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
		StorageFactory: factory,
		Logger:         logger,
		RequireTenant:  true,
	})

	handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("rejects request without tenant", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusUnauthorized {
			t.Errorf("expected status %d, got %d", http.StatusUnauthorized, rr.Code)
		}
	})

	t.Run("accepts request with tenant", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "tenant1")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("expected status %d, got %d", http.StatusOK, rr.Code)
		}
	})
}

func TestTenantMiddleware_DefaultTenant(t *testing.T) {
	logger := slog.Default()
	factory := newMockTenantAwareFactory()

	middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
		StorageFactory: factory,
		Logger:         logger,
		DefaultTenant:  "default",
		RequireTenant:  true,
	})

	var capturedTenant string
	handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedTenant = TenantFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("uses default tenant when not specified", func(t *testing.T) {
		capturedTenant = ""
		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if capturedTenant != "default" {
			t.Errorf("expected tenant 'default', got '%s'", capturedTenant)
		}
		if rr.Code != http.StatusOK {
			t.Errorf("expected status %d, got %d", http.StatusOK, rr.Code)
		}
	})

	t.Run("uses specified tenant over default", func(t *testing.T) {
		capturedTenant = ""
		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "tenant1")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if capturedTenant != "tenant1" {
			t.Errorf("expected tenant 'tenant1', got '%s'", capturedTenant)
		}
	})
}

func TestTenantMiddleware_ValidateTenant(t *testing.T) {
	logger := slog.Default()
	factory := newMockTenantAwareFactory()

	// Add an active tenant
	factory.tenantDAO.tenants["active-tenant"] = &entities.Tenant{
		ID:     "active-tenant",
		Name:   "Active Tenant",
		Status: "active",
	}

	// Add an inactive tenant
	factory.tenantDAO.tenants["inactive-tenant"] = &entities.Tenant{
		ID:     "inactive-tenant",
		Name:   "Inactive Tenant",
		Status: "suspended",
	}

	middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
		StorageFactory: factory,
		Logger:         logger,
		ValidateTenant: true,
	})

	handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("accepts active tenant", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "active-tenant")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("expected status %d, got %d", http.StatusOK, rr.Code)
		}
	})

	t.Run("rejects inactive tenant", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "inactive-tenant")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusUnauthorized {
			t.Errorf("expected status %d, got %d", http.StatusUnauthorized, rr.Code)
		}
	})

	t.Run("rejects unknown tenant", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "unknown-tenant")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusUnauthorized {
			t.Errorf("expected status %d, got %d", http.StatusUnauthorized, rr.Code)
		}
	})
}

func TestTenantFromContext(t *testing.T) {
	t.Run("returns empty for context without tenant", func(t *testing.T) {
		ctx := context.Background()
		result := TenantFromContext(ctx)
		if result != "" {
			t.Errorf("expected empty string, got '%s'", result)
		}
	})

	t.Run("returns tenant ID from context", func(t *testing.T) {
		ctx := WithTenant(context.Background(), "tenant1")
		result := TenantFromContext(ctx)
		if result != "tenant1" {
			t.Errorf("expected 'tenant1', got '%s'", result)
		}
	})
}

func TestGetTenantScopedFactory(t *testing.T) {
	factory := newMockTenantAwareFactory()

	t.Run("returns original factory when no tenant in context", func(t *testing.T) {
		ctx := context.Background()
		result, err := GetTenantScopedFactory(ctx, factory)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if result != factory {
			t.Error("expected original factory")
		}
	})

	t.Run("returns tenant-scoped factory when tenant in context", func(t *testing.T) {
		ctx := WithTenant(context.Background(), "tenant1")
		result, err := GetTenantScopedFactory(ctx, factory)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}

		// Check that the result is a tenant-scoped factory
		tenantFactory, ok := result.(*mockTenantAwareFactory)
		if !ok {
			t.Error("expected mockTenantAwareFactory")
		}
		if tenantFactory.tenantID != "tenant1" {
			t.Errorf("expected tenant ID 'tenant1', got '%s'", tenantFactory.tenantID)
		}
	})
}
