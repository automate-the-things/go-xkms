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
	"context"
	"crypto/tls"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/jeremyhahn/go-qrdb/sdk/go/testutil/qrdbdharness"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// TestRefreshUserCallContext_RemoteClientBindsTokenTenant pins that xkmsd
// with a remote qrdb client (no embedded node) sets the refresh re-check
// binder itself, so a refresh is not refused, and that the re-check runs in
// the token's tenant, not the request's.
func TestRefreshUserCallContext_RemoteClientBindsTokenTenant(t *testing.T) {
	client, _, err := testutil.NewQRDBFakeClient()
	require.NoError(t, err)
	s := &Server{qrdbClient: client}

	bind := s.refreshUserCallContext()
	require.NotNil(t, bind, "a remote client must set the re-check binder")

	reqCtx := qrdbsdk.ContextWithTenant(context.Background(), "other")
	bound, err := bind(reqCtx, "acme")
	require.NoError(t, err)
	tenant, ok := qrdbsdk.TenantFromContext(bound)
	require.True(t, ok)
	require.Equal(t, "acme", tenant)

	// The refresh of an "acme" user re-checks through that binder and passes.
	_, err = client.Users().CreateUser(context.Background(), &qrdbtransport.CreateUserRequest{
		Username: "alice", Email: "alice@example.com", TenantID: "acme",
	})
	require.NoError(t, err)
	var tenants []string
	issuer, err := rest.BuildTokenIssuer(context.Background(), rest.TokenIssuerParams{
		Backend:     xkmsmocks.NewMockKeyStore(),
		BackendName: "test",
		QRDBClient:  client,
		UserCallContext: func(ctx context.Context, tenantID string) (context.Context, error) {
			c, bindErr := bind(ctx, tenantID)
			if got, _ := qrdbsdk.TenantFromContext(c); bindErr == nil {
				tenants = append(tenants, got)
			}
			return c, bindErr
		},
	})
	require.NoError(t, err)
	pair, err := issuer.Mint(context.Background(), &auth.Identity{
		Subject:  "alice",
		TenantID: "acme",
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUsername},
	})
	require.NoError(t, err)
	_, err = issuer.Refresh(reqCtx, pair.RefreshToken)
	require.NoError(t, err)
	require.Equal(t, []string{"acme"}, tenants)
}

// TestRefreshUserCallContext_NoClientNoBinder pins that without a qrdb client
// no binder is built.
func TestRefreshUserCallContext_NoClientNoBinder(t *testing.T) {
	require.Nil(t, (&Server{}).refreshUserCallContext())
}


// startRemoteQRDB starts a go-qrdb node serving gRPC over mutual TLS and
// returns the datastore config that dials it as a remote go-qrdb.
func startRemoteQRDB(t *testing.T) config.DatastoreConfig {
	t.Helper()
	certDir := t.TempDir()
	ca, err := qrdbdharness.NewCA(certDir)
	require.NoError(t, err)
	serverKP, err := ca.Issue(certDir, qrdbdharness.WithSubject("node", ""), qrdbdharness.WithServerAuth())
	require.NoError(t, err)
	serverCert, err := serverKP.TLSCertificate()
	require.NoError(t, err)
	clientKP, err := ca.Issue(certDir, qrdbdharness.WithSubject("xkms", ""))
	require.NoError(t, err)
	ports, err := qrdbdharness.ReserveTCPPorts(2)
	require.NoError(t, err)

	qcfg := &qrdbsdk.DaemonConfig{}
	qcfg.Auth.Enabled = qrdbsdk.BoolPtr(false)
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
			ClientAuth:   tls.VerifyClientCertIfGiven,
			MinVersion:   tls.VersionTLS13,
		})},
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, res.Node.Close()) })

	return config.DatastoreConfig{
		Mode:   "remote",
		Engine: "memory",
		Remote: config.DatastoreRemoteConfig{
			Transport: "grpc",
			Address:   res.Node.Server().GRPCAddr(),
			TLS: config.TLSConfig{
				Enabled:  true,
				CAFile:   ca.CertPath,
				CertFile: clientKP.CertPath,
				KeyFile:  clientKP.KeyPath,
			},
		},
	}
}

// TestRemoteStart_DisabledUserRefreshRefused pins that xkmsd started against
// a remote go-qrdb builds its token issuer on the dialed client: refresh
// re-checks the user in go-qrdb, so a user disabled there cannot refresh.
func TestRemoteStart_DisabledUserRefreshRefused(t *testing.T) {
	s := newMinimalServer(t, &config.Config{Datastore: startRemoteQRDB(t)})
	require.NoError(t, s.initializeQRDBStorage())
	t.Cleanup(func() { assert.NoError(t, s.closeQRDBStorage()) })
	s.defaultBackendName = "test"
	s.backends = map[string]xkms.Backend{"test": xkmsmocks.NewMockKeyStore()}
	require.NoError(t, s.initializeTokenIssuer())
	require.NotNil(t, s.tokenIssuer)

	users := s.datastore.Load().Client().Users()
	ctx := qrdbsdk.ContextWithTenant(context.Background(), webAuthnSystemTenant)
	u, err := users.CreateUser(ctx, &qrdbtransport.CreateUserRequest{
		Username: "alice", Email: "alice@example.com", TenantID: webAuthnSystemTenant,
	})
	require.NoError(t, err)
	pair, err := s.tokenIssuer.Mint(context.Background(), &auth.Identity{
		Subject:  "alice",
		TenantID: webAuthnSystemTenant,
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUsername},
	})
	require.NoError(t, err)
	pair, err = s.tokenIssuer.Refresh(context.Background(), pair.RefreshToken)
	require.NoError(t, err, "an enabled user refreshes")

	require.NoError(t, users.DisableUser(ctx, u.ID))
	_, err = s.tokenIssuer.Refresh(context.Background(), pair.RefreshToken)
	require.ErrorIs(t, err, auth.ErrUserDisabled)
}
