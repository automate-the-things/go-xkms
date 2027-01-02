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
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// TestTenantMiddleware_SettingAfterConstruction verifies that a setting made
// on the configuration after the middleware was built, and before its first
// request, counts.
func TestTenantMiddleware_SettingAfterConstruction(t *testing.T) {
	tests := []struct {
		name       string
		set        func(*TenantMiddlewareConfig)
		tenant     string
		wantDetail string
	}{
		{
			name:       "RequireTenant",
			set:        func(c *TenantMiddlewareConfig) { c.RequireTenant = true },
			wantDetail: "Tenant ID is required",
		},
		{
			name:       "ValidateTenant",
			set:        func(c *TenantMiddlewareConfig) { c.ValidateTenant = true },
			tenant:     "unknown-tenant",
			wantDetail: "Unknown tenant",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &TenantMiddlewareConfig{
				StorageFactory: newTestTenantAwareFactory(),
				Logger:         slog.New(slog.DiscardHandler),
			}
			reached := false
			handler := NewTenantMiddleware(config).Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				reached = true
			}))
			tt.set(config)

			req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
			if tt.tenant != "" {
				req.Header.Set(TenantHeader, tt.tenant)
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusUnauthorized, rr.Code)
			assert.Contains(t, rr.Body.String(), tt.wantDetail)
			assert.False(t, reached, "a refused request must not reach the handler")
		})
	}
}

// TestTenantMiddleware_LoggerAndExtractorAfterConstruction verifies that a
// logger and a tenant extractor set on the configuration after the handler was
// built, and before its first request, replace those it was built with.
func TestTenantMiddleware_LoggerAndExtractorAfterConstruction(t *testing.T) {
	recorder := func(out *bytes.Buffer) *slog.Logger {
		return slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	var before, after bytes.Buffer
	config := &TenantMiddlewareConfig{
		Logger:          recorder(&before),
		TenantExtractor: func(*http.Request) string { return "early-tenant" },
	}
	var tenant string
	handler := NewTenantMiddleware(config).Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		tenant = TenantFromContext(r.Context())
	}))

	config.Logger = recorder(&after)
	config.TenantExtractor = func(*http.Request) string { return "late-tenant" }
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/acme/directory", nil))

	assert.Equal(t, "late-tenant", tenant)
	assert.Contains(t, after.String(), `msg="tenant context set" tenant_id=late-tenant`)
	assert.Empty(t, before.String(), "the replaced logger must receive nothing")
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

// testTenantDAO implements GenericDAO[*entities.Tenant] for testing
type testTenantDAO struct {
	tenants  map[uint64]*entities.Tenant
	getError error
}

func newTestTenantDAO() *testTenantDAO {
	return &testTenantDAO{
		tenants: make(map[uint64]*entities.Tenant),
	}
}

func (m *testTenantDAO) Save(_ context.Context, tenant *entities.Tenant) error {
	m.tenants[tenant.EntityID()] = tenant
	return nil
}

func (m *testTenantDAO) SaveWithCondition(_ context.Context, _ *entities.Tenant, _ qrdbsdk.Condition) error {
	panic("not implemented")
}

func (m *testTenantDAO) GetByNaturalKey(_ context.Context, _ string) (*entities.Tenant, error) {
	panic("not implemented")
}

func (m *testTenantDAO) CompareAndSwap(_ context.Context, _, _ *entities.Tenant) (bool, error) {
	panic("not implemented")
}

func (m *testTenantDAO) DeleteIfMatch(_ context.Context, _ *entities.Tenant) (bool, error) {
	panic("not implemented")
}

func (m *testTenantDAO) SaveIfAbsent(_ context.Context, _ *entities.Tenant) (bool, error) {
	panic("not implemented")
}

func (m *testTenantDAO) Get(_ context.Context, id uint64) (*entities.Tenant, error) {
	if m.getError != nil {
		return nil, m.getError
	}
	if tenant, ok := m.tenants[id]; ok {
		return tenant, nil
	}
	return nil, ErrTenantNotFound
}

func (m *testTenantDAO) Delete(_ context.Context, tenant *entities.Tenant) error {
	delete(m.tenants, tenant.EntityID())
	return nil
}

func (m *testTenantDAO) Count(_ context.Context) (int, error) {
	return len(m.tenants), nil
}

func (m *testTenantDAO) Page(_ context.Context, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.Tenant], error) {
	panic("not implemented")
}

func (m *testTenantDAO) ForEachPage(_ context.Context, _ qrdbsdk.PageQuery, _ qrdbsdk.PagerFunc[*entities.Tenant]) error {
	panic("not implemented")
}

func (m *testTenantDAO) EntityType() string {
	return "tenants"
}

func (m *testTenantDAO) QueryByIndex(_ context.Context, _ string, _ interface{}) ([]*entities.Tenant, error) {
	panic("not implemented")
}

func (m *testTenantDAO) QueryByCompoundIndex(_ context.Context, _ string, _ []interface{}) ([]*entities.Tenant, error) {
	panic("not implemented")
}

func (m *testTenantDAO) ScanByCompoundIndex(_ context.Context, _ string, _ []interface{}, _, _ interface{}) ([]*entities.Tenant, error) {
	panic("not implemented")
}

func (m *testTenantDAO) QueryOneByIndex(_ context.Context, fieldName string, value interface{}) (*entities.Tenant, error) {
	if fieldName == "ID" {
		id, ok := value.(string)
		if !ok {
			return nil, ErrTenantNotFound
		}
		for _, t := range m.tenants {
			if t.ID == id {
				return t, nil
			}
		}
		return nil, ErrTenantNotFound
	}
	return nil, ErrTenantNotFound
}

func (m *testTenantDAO) ScanByIndex(_ context.Context, _ string, _, _ interface{}) ([]*entities.Tenant, error) {
	panic("not implemented")
}

func (m *testTenantDAO) PageByIndex(_ context.Context, _ string, _ interface{}, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.Tenant], error) {
	panic("not implemented")
}

func (m *testTenantDAO) CountByIndex(_ context.Context, _ string, _ interface{}) (int, error) {
	panic("not implemented")
}

func (m *testTenantDAO) Find(_ context.Context) *qrdbsdk.QueryBuilder[*entities.Tenant] {
	panic("not implemented")
}

// testTenantAwareFactory implements TenantAwareFactory for testing
type testTenantAwareFactory struct {
	storage.Factory
	tenantDAO    *testTenantDAO
	tenantID     string
	tenantDAOErr error
}

func newTestTenantAwareFactory() *testTenantAwareFactory {
	return &testTenantAwareFactory{
		tenantDAO: newTestTenantDAO(),
	}
}

func (f *testTenantAwareFactory) TenantDAO() (qrdbsdk.GenericDAO[*entities.Tenant], error) {
	if f.tenantDAOErr != nil {
		return nil, f.tenantDAOErr
	}
	return f.tenantDAO, nil
}

func (f *testTenantAwareFactory) ForTenant(tenantID string) (storage.Factory, error) {
	return &testTenantAwareFactory{
		tenantDAO: f.tenantDAO,
		tenantID:  tenantID,
	}, nil
}

func (f *testTenantAwareFactory) GetTenantID() string {
	return f.tenantID
}

func (f *testTenantAwareFactory) TenantAccountDAO(tenantID string) (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	return nil, nil
}

func (f *testTenantAwareFactory) TenantOrderDAO(tenantID string, accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	return nil, nil
}

func (f *testTenantAwareFactory) TenantAuthorizationDAO(tenantID string, accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	return nil, nil
}

func (f *testTenantAwareFactory) TenantChallengeDAO(tenantID string, accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEChallenge], error) {
	return nil, nil
}

func (f *testTenantAwareFactory) TenantCertificateDAO(tenantID string) (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	return nil, nil
}

func (f *testTenantAwareFactory) TenantExternalAccountBindingDAO(tenantID string) (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return nil, nil
}

// nonTenantAwareFactory is a factory that does not support tenant awareness
type nonTenantAwareFactory struct{}

func (f *nonTenantAwareFactory) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	return nil, nil
}

func (f *nonTenantAwareFactory) OrderDAO(id uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	return nil, nil
}

func (f *nonTenantAwareFactory) AuthorizationDAO(id uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	return nil, nil
}

func (f *nonTenantAwareFactory) ChallengeDAO(id uint64) (qrdbsdk.GenericDAO[*entities.ACMEChallenge], error) {
	return nil, nil
}

func (f *nonTenantAwareFactory) CertificateDAO() (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	return nil, nil
}

func (f *nonTenantAwareFactory) NonceDAO() (qrdbsdk.GenericDAO[*entities.ACMENonce], error) {
	return nil, nil
}

func (f *nonTenantAwareFactory) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return nil, nil
}

func TestDefaultTenantExtractorCoverage(t *testing.T) {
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
		{
			name:     "extracts complex tenant ID",
			header:   "org-12345-tenant",
			expected: "org-12345-tenant",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
			if tt.header != "" {
				req.Header.Set(TenantHeader, tt.header)
			}

			result := DefaultTenantExtractor(req)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestSubdomainTenantExtractorCoverage(t *testing.T) {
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
		{
			name:     "extracts from deep subdomain",
			host:     "tenant.sub.acme.example.com",
			expected: "tenant",
		},
		{
			name:     "handles port with two-part domain",
			host:     "acme.com:443",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
			req.Host = tt.host

			result := SubdomainTenantExtractor(req)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestPathTenantExtractorCoverage(t *testing.T) {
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
		{
			name:     "extracts from longer path",
			path:     "/org123/v1/acme/directory",
			expected: "org123",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)

			result := PathTenantExtractor(req)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestPathTenantExtractorEmptyPath(t *testing.T) {
	// Test with manually constructed request with empty path
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: ""},
	}

	result := PathTenantExtractor(req)
	assert.Equal(t, "", result)
}

func TestTenantMiddlewareCoverage(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError}))

	t.Run("sets tenant from header", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
		middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
			StorageFactory: factory,
			Logger:         logger,
		})

		var capturedTenant string
		handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedTenant = TenantFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "tenant1")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, "tenant1", capturedTenant)
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("proceeds without tenant when not required", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
		middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
			StorageFactory: factory,
			Logger:         logger,
		})

		var capturedTenant string
		handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedTenant = TenantFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, "", capturedTenant)
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("rejects request without tenant when required", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
		middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
			StorageFactory: factory,
			Logger:         logger,
			RequireTenant:  true,
		})

		handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusUnauthorized, rr.Code)
	})

	t.Run("uses default tenant when not specified", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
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

		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, "default", capturedTenant)
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("validates active tenant", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
		at := &entities.Tenant{
			ID:     "active-tenant",
			Name:   "Active Tenant",
			Status: "active",
		}
		factory.tenantDAO.tenants[at.EntityID()] = at

		middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
			StorageFactory: factory,
			Logger:         logger,
			ValidateTenant: true,
		})

		handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "active-tenant")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("rejects inactive tenant", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
		it := &entities.Tenant{
			ID:     "inactive-tenant",
			Name:   "Inactive Tenant",
			Status: "suspended",
		}
		factory.tenantDAO.tenants[it.EntityID()] = it

		middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
			StorageFactory: factory,
			Logger:         logger,
			ValidateTenant: true,
		})

		handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "inactive-tenant")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusUnauthorized, rr.Code)
	})

	t.Run("rejects unknown tenant", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
		middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
			StorageFactory: factory,
			Logger:         logger,
			ValidateTenant: true,
		})

		handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "unknown-tenant")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusUnauthorized, rr.Code)
	})

	t.Run("handles tenant DAO creation error", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
		factory.tenantDAOErr = errors.New("DAO creation failed")

		middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
			StorageFactory: factory,
			Logger:         logger,
			ValidateTenant: true,
		})

		handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		req.Header.Set(TenantHeader, "any-tenant")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})

	t.Run("uses custom tenant extractor", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
		middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
			StorageFactory: factory,
			Logger:         logger,
			TenantExtractor: func(r *http.Request) string {
				return "custom-tenant"
			},
		})

		var capturedTenant string
		handler := middleware.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedTenant = TenantFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, "custom-tenant", capturedTenant)
	})
}

func TestTenantFromContextCoverage(t *testing.T) {
	t.Run("returns empty for context without tenant", func(t *testing.T) {
		ctx := context.Background()
		result := TenantFromContext(ctx)
		assert.Equal(t, "", result)
	})

	t.Run("returns tenant ID from context", func(t *testing.T) {
		ctx := WithTenant(context.Background(), "tenant1")
		result := TenantFromContext(ctx)
		assert.Equal(t, "tenant1", result)
	})

	t.Run("handles empty tenant ID", func(t *testing.T) {
		ctx := WithTenant(context.Background(), "")
		result := TenantFromContext(ctx)
		assert.Equal(t, "", result)
	})
}

func TestWithTenantCoverage(t *testing.T) {
	t.Run("adds tenant to context", func(t *testing.T) {
		ctx := context.Background()
		ctx = WithTenant(ctx, "tenant123")

		result := TenantFromContext(ctx)
		assert.Equal(t, "tenant123", result)
	})

	t.Run("overwrites existing tenant", func(t *testing.T) {
		ctx := WithTenant(context.Background(), "tenant1")
		ctx = WithTenant(ctx, "tenant2")

		result := TenantFromContext(ctx)
		assert.Equal(t, "tenant2", result)
	})
}

func TestGetTenantScopedFactoryCoverage(t *testing.T) {
	t.Run("returns original factory when no tenant in context", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
		ctx := context.Background()

		result, err := GetTenantScopedFactory(ctx, factory)
		require.NoError(t, err)
		assert.Equal(t, factory, result)
	})

	t.Run("returns tenant-scoped factory when tenant in context", func(t *testing.T) {
		factory := newTestTenantAwareFactory()
		ctx := WithTenant(context.Background(), "tenant1")

		result, err := GetTenantScopedFactory(ctx, factory)
		require.NoError(t, err)

		tenantFactory, ok := result.(*testTenantAwareFactory)
		require.True(t, ok)
		assert.Equal(t, "tenant1", tenantFactory.tenantID)
	})

	t.Run("returns original factory when factory is not tenant aware", func(t *testing.T) {
		factory := &nonTenantAwareFactory{}
		ctx := WithTenant(context.Background(), "tenant1")

		result, err := GetTenantScopedFactory(ctx, factory)
		require.NoError(t, err)
		assert.Equal(t, factory, result)
	})
}

func TestNewTenantMiddlewareDefaultExtractor(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError}))
	factory := newTestTenantAwareFactory()

	// Test that nil TenantExtractor gets replaced with default
	middleware := NewTenantMiddleware(&TenantMiddlewareConfig{
		StorageFactory:  factory,
		Logger:          logger,
		TenantExtractor: nil,
	})

	require.NotNil(t, middleware.config.TenantExtractor)

	// Verify the default extractor works
	req := httptest.NewRequest(http.MethodGet, "/acme/directory", nil)
	req.Header.Set(TenantHeader, "test-tenant")

	result := middleware.config.TenantExtractor(req)
	assert.Equal(t, "test-tenant", result)
}
