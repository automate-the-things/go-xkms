package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
)

// TestInviteCallContext_ServiceGrantCoversRedemption runs every user call the
// invite redemption routes make under the context Server wires into
// SetInviteCallContext, on a real embedded node with the production grant.
func TestInviteCallContext_ServiceGrantCoversRedemption(t *testing.T) {
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	// The node runs sealed, as xkmsd's embedded node does: only a sealed node
	// has the certificate provider that carries the certificate target guard
	// a users:add_cert_binding write requires.
	cfg.Seal.Enabled = true
	cfg.Seal.Strategy = "passphrase"
	passphrase := make([]byte, 32)
	_, err := rand.Read(passphrase)
	require.NoError(t, err)
	node, err := qrdbnode.NewStandaloneNode(context.Background(), cfg, nil,
		qrdbnode.WithSealPassphrase(passphrase), serviceprincipal.Option())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })
	s := &Server{qrdbNode: node}

	bind := s.inviteCallContext()
	require.NotNil(t, bind)
	ctx, err := bind(context.Background())
	require.NoError(t, err)
	users := node.Client().Users()

	created, err := users.CreateUser(ctx, &qrdbtransport.CreateUserRequest{
		Username: "invitee@example.com",
		Email:    "invitee@example.com",
		TenantID: qrdbsdk.SystemTenantID,
		Pending:  true,
	})
	require.NoError(t, err)

	_, err = users.GetUser(ctx, created.ID)
	require.NoError(t, err, "GetInvite/BeginInviteRegistration read the invited user")

	// ActivateInvitePIV's exact call: bind the certificate and activate the
	// pending account in one conditional commit.
	cert := inviteGrantTestCert(t)
	thumbprint := qrdbsdk.ComputeSPKIThumbprint(cert)
	_, err = users.ActivateWithCertBinding(ctx, created.ID, thumbprint, cert.NotAfter.Unix())
	require.NoError(t, err, "PIV redemption binds the certificate and activates the invited user")
	bound, err := users.GetUser(ctx, created.ID)
	require.NoError(t, err, "activatedWithBinding re-reads the account")
	assert.Equal(t, string(qrdbsdk.LifecycleActive), bound.Lifecycle)
	require.Len(t, bound.CertBindings, 1)
	assert.Equal(t, thumbprint, bound.CertBindings[0].Thumbprint, "the re-read sees the binding")

	// FinishInviteRegistration's activation of a second pending invitee.
	second, err := users.CreateUser(ctx, &qrdbtransport.CreateUserRequest{
		Username: "second@example.com",
		Email:    "second@example.com",
		TenantID: qrdbsdk.SystemTenantID,
		Pending:  true,
	})
	require.NoError(t, err)
	_, err = users.ActivatePending(ctx, second.ID)
	require.NoError(t, err, "passkey redemption activates the invited user")
}

func inviteGrantTestCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "invitee"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}
