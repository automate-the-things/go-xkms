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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// pivHostCA is a login-certificate issuer: its subject is the DN a host's
// PIVLogin.TrustedIssuers names.
type pivHostCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func newPIVHostCA(t *testing.T, cn string) *pivHostCA {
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
	return &pivHostCA{key: key, cert: cert}
}

// issue issues a login certificate for a fresh key naming tenantID in its
// SPIFFE SAN and OU.
func (ca *pivHostCA) issue(t *testing.T, tenantID, username string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return ca.issueFor(t, &key.PublicKey, tenantID, username)
}

// issueFor issues a login certificate for pub naming tenantID in its SPIFFE
// SAN and OU.
func (ca *pivHostCA) issueFor(t *testing.T, pub *ecdsa.PublicKey, tenantID, username string) *x509.Certificate {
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

// countingCertUsers counts the lookups that reach the node's user service.
type countingCertUsers struct {
	node  *qrdbnode.Node
	calls atomic.Int32
}

func (c *countingCertUsers) service() auth.CertUserResolver {
	c.calls.Add(1)
	if users := c.node.UserService(); users != nil {
		return users
	}
	return nil
}

// pivCertHost is a module host over an authorization-required node with
// tenant acme's administrator provisioned and bound to a certificate.
type pivCertHost struct {
	*authNodeHost
	ca    *pivHostCA
	users *countingCertUsers
	admin *x509.Certificate
}

// newPIVCertHost builds the host; withOption sets HostConfig.CertUserService.
func newPIVCertHost(t *testing.T, withOption bool) *pivCertHost {
	t.Helper()
	ca := newPIVHostCA(t, "PIV Host Test CA")
	users := &countingCertUsers{}
	var node *qrdbnode.Node
	hc := HostConfig{
		PIVLogin: &PIVLoginOptions{
			Enabled:         true,
			AllowUnattested: true,
			TrustDomain:     pivTenantTrustDomain,
			TrustedIssuers:  []string{ca.cert.Subject.String()},
		},
		// The token records are written on the service context, as a
		// host over an authorization-required node binds them.
		ServiceCallContext: func(ctx context.Context) (context.Context, error) {
			return node.ServiceContext(ctx)
		},
	}
	if withOption {
		hc.CertUserService = users.service
	}
	h := newAuthNodeHost(t, hc)
	node = h.node
	users.node = h.node
	p := &pivCertHost{authNodeHost: h, ca: ca, users: users}
	p.admin = p.provision(t, "acme", "admin", time.Now().Add(time.Hour))
	return p
}

// provision creates username in tenantID on the node's user service with
// the tenant's admin role and binds a fresh certificate to it, expiring at
// notAfter.
func (p *pivCertHost) provision(t *testing.T, tenantID, username string, notAfter time.Time) *x509.Certificate {
	t.Helper()
	svc := p.node.UserService()
	require.NotNil(t, svc)
	ctx := qrdbsdk.ContextWithTenant(context.Background(), tenantID)
	u, err := svc.CreateUser(ctx, &qrdbsdk.CreateUserRequest{
		Username: username, Email: username + "@" + tenantID + ".example", TenantID: tenantID,
	})
	require.NoError(t, err)
	cert := p.ca.issue(t, tenantID, username)
	_, err = svc.AddCertBinding(ctx, u.ID, qrdbsdk.ComputeSPKIThumbprint(cert), notAfter.Unix())
	require.NoError(t, err)
	return cert
}

// login posts a PIV login presenting cert (none when nil) with an optional
// tenant hint header.
func (p *pivCertHost) login(t *testing.T, cert *x509.Certificate, tenantHint string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login/piv", nil)
	if cert != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}
	if tenantHint != "" {
		req.Header.Set("X-Tenant-Id", tenantHint)
	}
	w := httptest.NewRecorder()
	p.srv.Handler().ServeHTTP(w, req)
	return w
}

// tokenTenant verifies the access token of a login response with the host's
// issuer key and returns the tenant it carries.
func (p *pivCertHost) tokenTenant(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var resp authTokenResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.AccessToken)
	verifier, err := auth.NewJWTAuthenticator(&auth.JWTConfig{
		PublicKey:  p.srv.tokenIssuer.PublicKey(),
		Issuer:     p.srv.tokenIssuer.IssuerName(),
		Audience:   p.srv.tokenIssuer.Audience(),
		HeaderName: "Authorization",
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+resp.AccessToken)
	id, err := verifier.AuthenticateHTTP(req)
	require.NoError(t, err)
	return id.TenantID
}

// TestHostPIVLogin_CertUserServiceLogsTenantAdminIn pins go-xkms#3591: on a
// node with authorization required, a module host given the node's user
// service logs a provisioned tenant administrator in by certificate, and
// the token carries the tenant.
func TestHostPIVLogin_CertUserServiceLogsTenantAdminIn(t *testing.T) {
	p := newPIVCertHost(t, true)

	w := p.login(t, p.admin, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "acme", p.tokenTenant(t, w))
	assert.Positive(t, p.users.calls.Load(), "the lookup ran on the node's user service")
}

// TestHostPIVLogin_WithoutCertUserServiceIsRefusedOnAuthNode pins the
// behaviour the option changes: without it the lookup runs on the host's
// client, which the node refuses for a caller-less read.
func TestHostPIVLogin_WithoutCertUserServiceIsRefusedOnAuthNode(t *testing.T) {
	p := newPIVCertHost(t, false)

	w := p.login(t, p.admin, "")
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Zero(t, p.users.calls.Load())
}

// TestHostPIVLogin_CertUserServiceRefusals drives the refusals and abuse
// cases through a host with the option set.
func TestHostPIVLogin_CertUserServiceRefusals(t *testing.T) {
	p := newPIVCertHost(t, true)

	t.Run("no certificate", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, p.login(t, nil, "").Code)
	})

	t.Run("unknown CA", func(t *testing.T) {
		// A certificate for acme's admin from an issuer the host does not
		// trust.
		other := newPIVHostCA(t, "Unknown CA")
		before := p.users.calls.Load()
		assert.Equal(t, http.StatusUnauthorized, p.login(t, other.issue(t, "acme", "admin"), "").Code)
		assert.Equal(t, before, p.users.calls.Load(), "an untrusted issuer never reaches the user service")
	})

	t.Run("certificate naming another tenant", func(t *testing.T) {
		// acme's administrator key under a certificate naming globex: the
		// binding is acme's, and globex is searched alone.
		other := p.provision(t, "globex", "admin", time.Now().Add(time.Hour))
		require.Equal(t, http.StatusOK, p.login(t, other, "").Code, "globex's own admin logs in")
		forged := p.ca.issueFor(t, p.admin.PublicKey.(*ecdsa.PublicKey), "globex", "admin")
		assert.Equal(t, http.StatusUnauthorized, p.login(t, forged, "").Code)
	})

	t.Run("tenant A certificate with a tenant B hint", func(t *testing.T) {
		w := p.login(t, p.admin, "globex")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, "acme", p.tokenTenant(t, w), "the hint never names the token's tenant")
	})

	t.Run("expired binding", func(t *testing.T) {
		// The node enrols no binding already expired, and the binding
		// carries whole seconds: bind one that expires on a whole second
		// several seconds out, prove it logs in, then wait until the clock
		// is a whole second past its expiry. Each login is a fresh request
		// with no session, so the refusal comes from the expiry alone.
		notAfter := time.Now().Add(5 * time.Second).Truncate(time.Second)
		expired := p.provision(t, "acme", "expired", notAfter)
		w := p.login(t, expired, "")
		require.Equal(t, http.StatusOK, w.Code, "the binding logs in before it expires: %s", w.Body.String())
		time.Sleep(time.Until(notAfter.Add(time.Second)))
		assert.Equal(t, http.StatusUnauthorized, p.login(t, expired, "").Code)
	})

	t.Run("disabled user", func(t *testing.T) {
		cert := p.provision(t, "acme", "disabled", time.Now().Add(time.Hour))
		svc := p.node.UserService()
		ctx := qrdbsdk.ContextWithTenant(context.Background(), "acme")
		u, err := svc.GetUserByUsername(ctx, "acme", "disabled")
		require.NoError(t, err)
		require.NoError(t, svc.DisableUser(ctx, u.ID))
		assert.Equal(t, http.StatusUnauthorized, p.login(t, cert, "").Code)
	})
}

// TestHostPIVLogin_CertUserServiceReachedByPIVLoginOnly proves a caller-less
// request gains no other read through the option: another module route,
// presented the administrator's certificate, does not reach the node's
// user service.
func TestHostPIVLogin_CertUserServiceReachedByPIVLoginOnly(t *testing.T) {
	p := newPIVCertHost(t, true)

	for _, path := range []string{"/api/v1/auth/me", "/api/v1/keys?backend=test", "/api/v1/auth/validate"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.admin}}
		w := httptest.NewRecorder()
		p.srv.Handler().ServeHTTP(w, req)
		assert.NotEqual(t, http.StatusOK, w.Code, "%s: the certificate authenticates no other route", path)
	}
	assert.Zero(t, p.users.calls.Load(), "no other route reaches the node's user service")

	require.Equal(t, http.StatusOK, p.login(t, p.admin, "").Code)
	assert.Positive(t, p.users.calls.Load())
}
