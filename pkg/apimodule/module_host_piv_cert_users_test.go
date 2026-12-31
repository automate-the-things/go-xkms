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

package apimodule

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// moduleCertCA is a login-certificate issuer for the module's PIV login.
type moduleCertCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func newModuleCertCA(t *testing.T, cn string) *moduleCertCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &moduleCertCA{key: key, cert: cert}
}

// issueFor issues a login certificate for pub naming tenantID in its SPIFFE
// SAN and OU.
func (ca *moduleCertCA) issueFor(t *testing.T, pub *ecdsa.PublicKey, tenantID, username string) *x509.Certificate {
	t.Helper()
	uri, err := url.Parse("spiffe://" + tenantID + "/user/" + username)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: username, OrganizationalUnit: []string{tenantID}},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, pub, ca.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func (ca *moduleCertCA) issue(t *testing.T, tenantID, username string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return ca.issueFor(t, &key.PublicKey, tenantID, username)
}

// moduleCertHost is a module host over a go-qrdb node with authorization
// required, tenant acme's administrator provisioned and bound to a
// certificate.
type moduleCertHost struct {
	node  *qrdbnode.Node
	srv   *rest.Server
	ca    *moduleCertCA
	calls atomic.Int32
	admin *x509.Certificate
}

// newModuleCertHost composes the module with WithCertUserService when
// withOption is set.
func newModuleCertHost(t *testing.T, withOption bool) *moduleCertHost {
	t.Helper()
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Auth.Enabled = qrdbsdk.BoolPtr(true)
	cfg.Auth.DefaultTenant = qrdbsdk.SystemTenantID
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	cfg.Seal.Enabled = false
	node, err := qrdbnode.NewStandaloneNode(context.Background(), cfg, nil, serviceprincipal.Option())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"test": xkmsmocks.NewMockKeyStore()},
		DefaultBackend: "test",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)

	h := &moduleCertHost{node: node, ca: newModuleCertCA(t, "Module PIV Test CA")}
	opts := []Option{
		WithQRDBClient(node.Client),
		WithServiceContext(node.ServiceContext),
		WithPIVLogin(&rest.PIVLoginOptions{
			Enabled:         true,
			AllowUnattested: true,
			TrustDomain:     "xkms.test",
			TrustedIssuers:  []string{h.ca.cert.Subject.String()},
		}),
	}
	if withOption {
		opts = append(opts, WithCertUserService(func() auth.CertUserResolver {
			h.calls.Add(1)
			if users := node.UserService(); users != nil {
				return users
			}
			return nil
		}))
	}
	m, err := NewModule(func() *xkms.XKMSService { return svc }, opts...)
	require.NoError(t, err)
	h.srv, err = m.restServer()
	require.NoError(t, err)
	require.NotNil(t, h.srv)
	h.admin = h.provision(t, "acme", "admin", time.Now().Add(time.Hour))
	return h
}

// provision creates username in tenantID on the node's user service and
// binds a fresh certificate to it, expiring at notAfter.
func (h *moduleCertHost) provision(t *testing.T, tenantID, username string, notAfter time.Time) *x509.Certificate {
	t.Helper()
	svc := h.node.UserService()
	require.NotNil(t, svc)
	ctx := qrdbsdk.ContextWithTenant(context.Background(), tenantID)
	u, err := svc.CreateUser(ctx, &qrdbsdk.CreateUserRequest{
		Username: username, Email: username + "@" + tenantID + ".example", TenantID: tenantID,
	})
	require.NoError(t, err)
	cert := h.ca.issue(t, tenantID, username)
	_, err = svc.AddCertBinding(ctx, u.ID, qrdbsdk.ComputeSPKIThumbprint(cert), notAfter.Unix())
	require.NoError(t, err)
	return cert
}

// do serves method path presenting cert (none when nil) with an optional
// tenant hint.
func (h *moduleCertHost) do(t *testing.T, method, path string, cert *x509.Certificate, tenantHint string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if cert != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}
	if tenantHint != "" {
		req.Header.Set("X-Tenant-Id", tenantHint)
	}
	w := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(w, req)
	return w
}

func (h *moduleCertHost) login(t *testing.T, cert *x509.Certificate, tenantHint string) *httptest.ResponseRecorder {
	t.Helper()
	return h.do(t, http.MethodPost, "/api/v1/auth/login/piv", cert, tenantHint)
}

// tokenTenant reads the tenant_id claim of a login response's access token.
// The host's own tests verify the signature; here the claim is what counts.
func tokenTenant(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	parts := strings.Split(resp.AccessToken, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	tenant, _ := claims["tenant_id"].(string)
	return tenant
}

// TestModule_WithCertUserService_LogsTenantAdminIn pins go-xkms#3591 on the
// module: composed with WithCertUserService over a node with authorization
// required, the module's PIV login logs a provisioned tenant administrator
// in by certificate, and the token carries the tenant.
func TestModule_WithCertUserService_LogsTenantAdminIn(t *testing.T) {
	h := newModuleCertHost(t, true)

	w := h.login(t, h.admin, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "acme", tokenTenant(t, w))
	assert.Positive(t, h.calls.Load(), "the lookup ran on the node's user service")
}

// TestModule_WithoutCertUserService_Unchanged pins the behaviour without the
// option: the lookup runs on the host's client with no caller, which the
// node refuses.
func TestModule_WithoutCertUserService_Unchanged(t *testing.T) {
	h := newModuleCertHost(t, false)

	assert.Equal(t, http.StatusUnauthorized, h.login(t, h.admin, "").Code)
	assert.Zero(t, h.calls.Load())
}

// TestModule_WithCertUserService_Refusals drives the refusals and abuse
// cases through a module composed with the option.
func TestModule_WithCertUserService_Refusals(t *testing.T) {
	h := newModuleCertHost(t, true)

	t.Run("no certificate", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, h.login(t, nil, "").Code)
	})

	t.Run("unknown CA", func(t *testing.T) {
		other := newModuleCertCA(t, "Unknown CA")
		before := h.calls.Load()
		assert.Equal(t, http.StatusUnauthorized, h.login(t, other.issue(t, "acme", "admin"), "").Code)
		assert.Equal(t, before, h.calls.Load(), "an untrusted issuer never reaches the user service")
	})

	t.Run("certificate naming another tenant", func(t *testing.T) {
		other := h.provision(t, "globex", "admin", time.Now().Add(time.Hour))
		require.Equal(t, http.StatusOK, h.login(t, other, "").Code, "globex's own admin logs in")
		forged := h.ca.issueFor(t, h.admin.PublicKey.(*ecdsa.PublicKey), "globex", "admin")
		assert.Equal(t, http.StatusUnauthorized, h.login(t, forged, "").Code)
	})

	t.Run("tenant A certificate with a tenant B hint", func(t *testing.T) {
		// A request cannot steer the lookup: the hint names neither the
		// service nor the token's tenant.
		w := h.login(t, h.admin, "globex")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, "acme", tokenTenant(t, w))
	})

	t.Run("expired binding", func(t *testing.T) {
		// The binding carries whole seconds: expire it on a whole second
		// several seconds out, prove it logs in, then wait until the clock
		// is a whole second past its expiry. Each login is a fresh request
		// with no session, so the refusal comes from the expiry alone.
		notAfter := time.Now().Add(5 * time.Second).Truncate(time.Second)
		expired := h.provision(t, "acme", "expired", notAfter)
		w := h.login(t, expired, "")
		require.Equal(t, http.StatusOK, w.Code, "the binding logs in before it expires: %s", w.Body.String())
		time.Sleep(time.Until(notAfter.Add(time.Second)))
		assert.Equal(t, http.StatusUnauthorized, h.login(t, expired, "").Code)
	})

	t.Run("disabled user", func(t *testing.T) {
		cert := h.provision(t, "acme", "disabled", time.Now().Add(time.Hour))
		svc := h.node.UserService()
		ctx := qrdbsdk.ContextWithTenant(context.Background(), "acme")
		u, err := svc.GetUserByUsername(ctx, "acme", "disabled")
		require.NoError(t, err)
		require.NoError(t, svc.DisableUser(ctx, u.ID))
		assert.Equal(t, http.StatusUnauthorized, h.login(t, cert, "").Code)
	})
}

// TestModule_WithCertUserService_ReachedByPIVLoginOnly proves a caller-less
// request gains no other read through the option: other module routes,
// presented the administrator's certificate, never reach the node's user
// service.
func TestModule_WithCertUserService_ReachedByPIVLoginOnly(t *testing.T) {
	h := newModuleCertHost(t, true)

	for _, path := range []string{"/api/v1/auth/me", "/api/v1/keys?backend=test", "/api/v1/auth/validate"} {
		w := h.do(t, http.MethodGet, path, h.admin, "")
		assert.NotEqual(t, http.StatusOK, w.Code, "%s: the certificate authenticates no other route", path)
	}
	assert.Zero(t, h.calls.Load(), "no other route reaches the node's user service")

	require.Equal(t, http.StatusOK, h.login(t, h.admin, "").Code)
	assert.Positive(t, h.calls.Load())
}
