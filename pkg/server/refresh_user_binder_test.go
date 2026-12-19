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

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/jeremyhahn/go-qrdb/sdk/go/testutil/qrdbdharness"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// TestRefreshUserCallContext_NoNodeNoBinder pins that without an embedded
// node xkmsd builds no re-check binder, a qrdb client or not.
func TestRefreshUserCallContext_NoNodeNoBinder(t *testing.T) {
	require.Nil(t, (&Server{}).refreshUserCallContext())
	client, _, err := testutil.NewQRDBFakeClient()
	require.NoError(t, err)
	require.Nil(t, (&Server{qrdbClient: client}).refreshUserCallContext())
}

// remoteQRDB is a go-qrdb node serving gRPC over mutual TLS with
// authentication on, and the CA that issues its client certificates.
type remoteQRDB struct {
	node    *qrdbnode.Node
	ca      *qrdbdharness.CA
	certDir string
	// cfg dials the node as xkmsd: the bootstrap admin's certificate.
	cfg config.DatastoreConfig
}

// startRemoteQRDB starts a go-qrdb node with authentication on that
// requires a client certificate, and returns it with the datastore config
// that dials it as a remote go-qrdb under the bootstrap admin's credential.
func startRemoteQRDB(t *testing.T) *remoteQRDB {
	t.Helper()
	certDir := t.TempDir()
	ca, err := qrdbdharness.NewCA(certDir)
	require.NoError(t, err)
	serverKP, err := ca.Issue(certDir, qrdbdharness.WithSubject("node", ""), qrdbdharness.WithServerAuth())
	require.NoError(t, err)
	serverCert, err := serverKP.TLSCertificate()
	require.NoError(t, err)
	ports, err := qrdbdharness.ReserveTCPPorts(2)
	require.NoError(t, err)

	qcfg := &qrdbsdk.DaemonConfig{}
	qcfg.Auth.Enabled = qrdbsdk.BoolPtr(true)
	qcfg.Auth.DefaultTenant = qrdbsdk.SystemTenantID
	// The bootstrap admin is created without a certificate binding: under
	// "enrolled" its certificate authenticates on CN and tenant.
	qcfg.Auth.MTLSBindingPolicy = "enrolled"
	qcfg.Raft.DataDir = t.TempDir()
	qcfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	qcfg.Protocols.REST = true
	qcfg.Protocols.GRPC = true
	qcfg.Server.Host = "127.0.0.1"
	qcfg.Server.AdminPort = ports[0]
	qcfg.Server.GRPCPort = ports[1]

	res, err := embeddednode.NewNode(context.Background(), &embeddednode.NodeOptions{
		QRDB:   qcfg,
		Logger: setupLogger(config.LoggingConfig{Level: "error", Format: "json"}),
		ServerOptions: []qrdbserver.ServerOption{qrdbserver.WithServerTLS(&tls.Config{
			Certificates: []tls.Certificate{serverCert},
			ClientCAs:    ca.Pool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			MinVersion:   tls.VersionTLS13,
		})},
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, res.Node.Close()) })
	_, err = RunFirstBoot(context.Background(), res.Node, FirstBootParams{Logger: slog.Default()})
	require.NoError(t, err)

	r := &remoteQRDB{node: res.Node, ca: ca, certDir: certDir}
	r.cfg = r.datastoreAs(t, remoteAdminUsername)
	return r
}

// remoteAdminUsername is the remote node's bootstrap admin, whose
// certificate xkmsd dials with.
const remoteAdminUsername = "admin"

// datastoreAs returns the datastore config dialing the node with a client
// certificate naming user cn in the system tenant.
func (r *remoteQRDB) datastoreAs(t *testing.T, cn string) config.DatastoreConfig {
	t.Helper()
	kp, err := r.ca.Issue(t.TempDir(), qrdbdharness.WithSubject(cn, qrdbsdk.SystemTenantID))
	require.NoError(t, err)
	return config.DatastoreConfig{
		Mode:   "remote",
		Engine: "memory",
		Remote: config.DatastoreRemoteConfig{
			Transport: "grpc",
			Address:   r.node.Server().GRPCAddr(),
			TLS: config.TLSConfig{
				Enabled:  true,
				CAFile:   r.ca.CertPath,
				CertFile: kp.CertPath,
				KeyFile:  kp.KeyPath,
			},
		},
	}
}

// TestRemoteStart_RefreshRefused pins that xkmsd started against a remote
// go-qrdb (authentication on, xkmsd presenting its client certificate)
// refuses every refresh with rest.ErrRefreshUserBinderRequired, through the
// issuer and through the refresh handler, while login still mints.
func TestRemoteStart_RefreshRefused(t *testing.T) {
	s := startRemoteXKMS(t, startRemoteQRDB(t).cfg)
	ctx := qrdbsdk.ContextWithTenant(context.Background(), webAuthnSystemTenant)
	_, err := s.datastore.Load().Client().Users().CreateUser(ctx, &qrdbtransport.CreateUserRequest{
		Username: "alice", Email: "alice@example.com", TenantID: webAuthnSystemTenant,
	})
	require.NoError(t, err)
	mint := func() string {
		pair, err := s.tokenIssuer.Mint(context.Background(), &auth.Identity{
			Subject:  "alice",
			TenantID: webAuthnSystemTenant,
			Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUsername},
		})
		require.NoError(t, err, "login still mints")
		return pair.RefreshToken
	}

	_, err = s.tokenIssuer.Refresh(ctx, mint())
	require.ErrorIs(t, err, rest.ErrRefreshUserBinderRequired)

	restCfg, err := s.buildRESTConfig()
	require.NoError(t, err)
	srv, err := rest.NewServer(restCfg)
	require.NoError(t, err)
	h := srv.Handler()
	body, err := json.Marshal(map[string]string{"refresh_token": mint()})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)
}

// startRemoteXKMS starts xkmsd against the remote go-qrdb r with its token
// issuer built.
func startRemoteXKMS(t *testing.T, ds config.DatastoreConfig) *Server {
	t.Helper()
	s := newMinimalServer(t, &config.Config{Datastore: ds})
	require.NoError(t, s.initializeQRDBStorage())
	t.Cleanup(func() { assert.NoError(t, s.closeQRDBStorage()) })
	s.defaultBackendName = "test"
	s.backends = map[string]xkms.Backend{"test": xkmsmocks.NewMockKeyStore()}
	require.NoError(t, s.initializeTokenIssuer())
	require.NotNil(t, s.tokenIssuer)
	return s
}

// TestRemoteStart_UnauthorizedCredentialRefused is the control of the remote
// tests: the node authenticates every call, so a certificate naming no
// account of the system tenant cannot read the user xkmsd's credential
// reads.
func TestRemoteStart_UnauthorizedCredentialRefused(t *testing.T) {
	r := startRemoteQRDB(t)
	admin := startRemoteXKMS(t, r.cfg)
	ctx := qrdbsdk.ContextWithTenant(context.Background(), webAuthnSystemTenant)
	_, err := admin.datastore.Load().Client().Users().CreateUser(ctx, &qrdbtransport.CreateUserRequest{
		Username: "alice", Email: "alice@example.com", TenantID: webAuthnSystemTenant,
	})
	require.NoError(t, err)
	_, err = admin.datastore.Load().Client().Users().GetUserByUsername(ctx, webAuthnSystemTenant, "alice")
	require.NoError(t, err, "xkmsd's credential reads the user")

	s := newMinimalServer(t, &config.Config{Datastore: r.datastoreAs(t, "mallory")})
	if err := s.initializeQRDBStorage(); err != nil {
		return // refused at open
	}
	t.Cleanup(func() { assert.NoError(t, s.closeQRDBStorage()) })
	_, err = s.datastore.Load().Client().Users().GetUserByUsername(ctx, webAuthnSystemTenant, "alice")
	require.Error(t, err, "an unauthorized credential must be refused")
}
