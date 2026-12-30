package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// tenantLoginCADER returns the login CA certificate the server's factory
// serves for tenantID.
func tenantLoginCADER(t *testing.T, s *Server, tenantID string) []byte {
	t.Helper()
	require.NotNil(t, s.tenantCAKeys, "New must install the tenant login CA factory")
	p, err := s.tenantCAKeys.ProviderForTenant(tenantID)
	require.NoError(t, err)
	cert, err := p.Certificate(context.Background())
	require.NoError(t, err)
	signer, err := p.Signer(context.Background())
	require.NoError(t, err)
	require.True(t, tenantLoginCACertFor(cert, signer.Public()), "the served login CA must be over the live key")
	return cert.Raw
}

// authenticateCert runs the node's own authentication of an HTTP request
// whose TLS peer presented cert.
func authenticateCert(t *testing.T, s *Server, cert, ca *x509.Certificate) (*qrdbsdk.Identity, error) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	// As a TLS listener that verified the client certificate leaves it.
	r.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{cert},
		VerifiedChains:    [][]*x509.Certificate{{cert, ca}},
	}
	ctx := qrdbsdk.WithTLSState(r.Context(), r.TLS)
	_, id, err := s.qrdbNode.AuthMiddleware().AuthenticateHTTP(ctx, httptest.NewRecorder(), r.WithContext(ctx))
	return id, err
}

// permCertsIssue is go-qrdb's "certs:issue" permission; sdk/go exports the
// Permission type but no constant for it.
const permCertsIssue qrdbsdk.Permission = "certs:issue"

// e2eServicePrincipal builds the identity go-qrdb's auth.NewServicePrincipal
// returns (sdk/go does not export the constructor): the service principal
// name in tenantID, holding exactly perms.
func e2eServicePrincipal(t *testing.T, name, tenantID string, perms []string) *qrdbsdk.Identity {
	t.Helper()
	id := &qrdbsdk.Identity{
		Subject:          qrdbsdk.ServicePrincipalSubjectPrefix + name,
		TenantID:         tenantID,
		ScopePermissions: append([]string(nil), perms...),
		Metadata:         map[string]string{"qrdb_service_principal": name},
	}
	require.True(t, qrdbsdk.IsServicePrincipal(id), "identity must be a go-qrdb service principal")
	return id
}

// The tenant login CA seam end to end through a real embedded go-qrdb node:
// a tenant onboarded through xkms gets its login CA from the xkms key
// factory, go-qrdb issues an account certificate under it, the certificate
// authenticates, and after a restart on the same data the same CA is served
// and the same credential still authenticates.
func TestServer_TenantLoginCANodeE2E_OnboardLoginRestart(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}

	s, err := New(cfg)
	require.NoError(t, err)
	stopped := false
	defer func() {
		if !stopped {
			_ = s.Shutdown()
		}
	}()
	require.NotNil(t, s.qrdbNode, "the embedded node must run")

	ctx := context.Background()
	const tenantID = "e2e-tenant"
	_, err = s.xkmsService.CreateTenant(ctx, &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(), ID: tenantID, Name: "E2E Tenant"})
	require.NoError(t, err)
	caDER := tenantLoginCADER(t, s, tenantID)

	// A tenant administrator of the new tenant: go-qrdb scopes account and
	// certificate administration to the caller's own tenant.
	adminCtx := qrdbsdk.WithIdentity(qrdbsdk.ContextWithTenant(ctx, tenantID), e2eServicePrincipal(t, "xkms-e2e-tenant-admin", tenantID, []string{
		string(qrdbsdk.PermissionUsersCreate), string(qrdbsdk.PermissionUsersRead), string(qrdbsdk.PermissionUsersUpdate), string(permCertsIssue),
	}))
	account, err := s.qrdbNode.UserService().CreateUser(adminCtx, &qrdbsdk.CreateUserRequest{
		Username: "alice",
		Email:    "alice@e2e-tenant.example",
		TenantID: tenantID,
	})
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice"}}, key)
	require.NoError(t, err)
	enrolled, err := s.qrdbNode.Client().Certs().IssueCert(adminCtx, &qrdbtransport.IssueCertRequest{
		Username: "alice",
		CSRPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	})
	require.NoError(t, err)
	require.Equal(t, account.ID, enrolled.UserID)
	block, _ := pem.Decode([]byte(enrolled.CertPEM))
	require.NotNil(t, block)
	leaf, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	require.NoError(t, leaf.CheckSignatureFrom(caCert), "the account certificate must be issued under the xkms login CA")

	id, err := authenticateCert(t, s, leaf, caCert)
	require.NoError(t, err, "the issued certificate must authenticate")
	require.Equal(t, tenantID, id.TenantID)
	require.Equal(t, account.ID, id.UserID)

	stopped = true
	require.NoError(t, s.Shutdown())
	xkms.Reset()

	restarted, err := New(cfg)
	require.NoError(t, err)
	defer func() { _ = restarted.Shutdown() }()
	require.Equal(t, caDER, tenantLoginCADER(t, restarted, tenantID), "a restart must keep the tenant's login CA")
	id, err = authenticateCert(t, restarted, leaf, caCert)
	require.NoError(t, err, "the credential must still authenticate after a restart")
	require.Equal(t, tenantID, id.TenantID)
	require.Equal(t, account.ID, id.UserID)
}
