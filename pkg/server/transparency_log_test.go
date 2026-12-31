//go:build qrdb_vlog

// The node log tests need go-qrdb's verifiable-log service, compiled in only
// with the qrdb_vlog tag (part of the repository's default tag set), so the
// whole file builds with it and a node without the service is a failure.

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"strings"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/testing/fipstest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestHeadSignerOptions_KeepsTheProvider proves the embedded node is given
// the CA-backed head-signer provider, so verifiable-log checkpoints are
// signed with the CA key rather than go-qrdb's software key, and that the
// server keeps it for the CA's log appender; a server without a CA keeps none.
func TestHeadSignerOptions_KeepsTheProvider(t *testing.T) {
	none := &Server{config: &config.Config{}}
	require.Empty(t, none.tlogHeadSignerOptions())
	require.Nil(t, none.headSignerProvider)

	s := &Server{config: &config.Config{CA: ca.DefaultMultiIdentityCAConfigWithIntermediate()}}
	require.Len(t, s.tlogHeadSignerOptions(), 1)
	require.NotNil(t, s.headSignerProvider, "the provider is kept for the CA's log appender")
}

// selfSignedCA returns a P-256 CA key and its self-signed certificate.
func selfSignedCA(t *testing.T, cn string) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return key, cert
}

// TestBindCAProviders_UnsupportedCAKeyWarnsLogOff checks that binding a CA
// whose key no log checkpoint can be signed with succeeds, logs once that
// the transparency log is off and reports it as a degraded health check; a
// P-256 CA does neither.
func TestBindCAProviders_UnsupportedCAKeyWarnsLogOff(t *testing.T) {
	for name, curve := range map[string]elliptic.Curve{"P-384": elliptic.P384(), "P-256": elliptic.P256()} {
		t.Run(name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			require.NoError(t, err)
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)

			var buf bytes.Buffer
			s := &Server{
				config:        &config.Config{CA: ca.DefaultMultiIdentityCAConfigWithIntermediate()},
				logger:        slog.New(slog.NewTextHandler(&buf, nil)),
				healthChecker: qrdbsdk.NewHealthChecker(),
			}
			require.Len(t, s.tlogHeadSignerOptions(), 1)
			trusted := &tlogTestCA{signer: key, cert: cert}
			s.mu.Lock()
			s.ca = trusted
			s.mu.Unlock()
			require.NoError(t, s.bindCAProviders(trusted))

			_, kerr := s.headSignerProvider.KeyType(context.Background())
			if curve == elliptic.P256() {
				require.NoError(t, kerr)
				require.NotContains(t, buf.String(), "Transparency log off")
				require.NotContains(t, s.healthChecker.GetAllChecks(), transparencyLogHealthCheck)
				return
			}
			require.True(t, tlog.IsUnsupportedKey(kerr))
			require.Equal(t, 1, strings.Count(buf.String(), "Transparency log off"))
			// The log being off shows in the node's readiness output as a
			// degraded check, for as long as the node runs.
			results := s.healthChecker.Ready(context.Background())
			require.Len(t, results, 1)
			require.Equal(t, transparencyLogHealthCheck, results[0].Name)
			require.Equal(t, qrdbsdk.HealthCheckStatusDegraded, results[0].Status)
			require.Contains(t, results[0].Message, "Transparency log off")
		})
	}
}

// TestEmbeddedNode_LogCheckpointSignedWithCAKey starts the embedded node
// through New, which builds and binds the server's CA, and signs a
// verifiable-log checkpoint through the node: the checkpoint verifies under
// the CA key and not under another key, so the node applied the head-signer
// option rather than go-qrdb's software key.
func TestEmbeddedNode_LogCheckpointSignedWithCAKey(t *testing.T) {
	// In FIPS mode go-qrdb separates duties and seeds no Owner role to act as.
	if !fipstest.OutsideFIPS(t) {
		return
	}
	xkms.Reset()
	defer xkms.Reset()
	ctx := context.Background()

	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	s, err := New(cfg)
	require.NoError(t, err)
	defer func() { _ = s.Shutdown() }()

	require.NotNil(t, s.CA())
	caSigner, err := s.CA().Signer(ctx)
	require.NoError(t, err)
	otherKey, _ := selfSignedCA(t, "other-ca")

	// The node's log service authorizes every call: act as the first-boot
	// owner of the system tenant.
	svcs := s.qrdbNode.Services()
	require.NotNil(t, svcs)
	require.NotNil(t, svcs.Log, "built with qrdb_vlog, but the embedded node exposes no verifiable-log service (Services().Log is nil)")
	owner, err := svcs.Role.GetRoleByName(qrdbsdk.ContextWithTenant(ctx, qrdbsdk.SystemTenantID),
		qrdbsdk.SystemTenantID, "owner")
	require.NoError(t, err)
	caller := &qrdbsdk.Identity{Subject: "owner", TenantID: qrdbsdk.SystemTenantID, Roles: []string{owner.ID}}
	ctx = qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, caller), qrdbsdk.SystemTenantID)

	// A log of the test's own: the server's first-boot issuance already
	// created the issuance log under the server's CA key.
	const origin = "xkms.test/checkpoint"
	vl := s.qrdbClient.Vlog()
	_, err = vl.VlogCreate(ctx, &vlogwire.CreateRequest{
		Log: "checkpoint", Origin: origin,
		SigningKeyType: qrdbsdk.HeadSignatureECDSAP256SHA256,
	})
	require.NoError(t, err)
	_, err = vl.VlogAppend(ctx, &vlogwire.AppendRequest{Log: "checkpoint", Entries: [][]byte{[]byte("cert-1")}})
	require.NoError(t, err)
	signed, err := vl.VlogSignHead(ctx, &vlogwire.LogRequest{Log: "checkpoint"})
	require.NoError(t, err)
	require.Equal(t, uint64(1), signed.Head.Size)

	require.NoError(t, tlog.VerifyHead(caSigner.Public(), origin, signed.Head),
		"the checkpoint must verify under the CA key")
	require.Error(t, tlog.VerifyHead(&otherKey.PublicKey, origin, signed.Head),
		"the checkpoint must not verify under another key")
}

// TestEmbeddedNode_TransparencyLogAppendsToNodeLog proves the appender the
// server hands the CA (compose.CAParams.TransparencyLog) writes to the
// node's own issuance log: created on first use, signed by the CA key, and authorized without a caller identity of its own.
func TestEmbeddedNode_TransparencyLogAppendsToNodeLog(t *testing.T) {
	// In FIPS mode go-qrdb separates duties and seeds no Owner role to act as.
	if !fipstest.OutsideFIPS(t) {
		return
	}
	xkms.Reset()
	defer xkms.Reset()
	ctx := context.Background()

	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	s, err := New(cfg)
	require.NoError(t, err)
	defer func() { _ = s.Shutdown() }()

	appender := s.transparencyLog()
	require.NotNil(t, s.qrdbNode.Services().Log, "built with qrdb_vlog, but the embedded node exposes no verifiable-log service")
	require.NotNil(t, appender, "a server with a qrdb client hands the CA an appender")

	owner := &qrdbsdk.Identity{Subject: "owner", TenantID: qrdbsdk.SystemTenantID,
		Roles: []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, "owner")}}
	octx := qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, owner), qrdbsdk.SystemTenantID)
	vl := s.qrdbClient.Vlog()

	// The server's first-boot issuance already created the log and
	// appended its certificates.
	before, err := vl.VlogHead(octx, &vlogwire.LogRequest{Log: tlog.LogIssuance})
	require.NoError(t, err)
	require.NotZero(t, before.Size, "first-boot issuance appends cert-issued entries")

	require.NoError(t, tlog.AppendEntry(ctx, appender, tlog.CertIssued{SHA256: "00", Serial: "1"}))
	require.NoError(t, tlog.AppendEntry(ctx, appender, tlog.CertIssued{SHA256: "01", Serial: "2"}))

	signed, err := vl.VlogSignHead(octx, &vlogwire.LogRequest{Log: tlog.LogIssuance})
	require.NoError(t, err)
	require.Equal(t, before.Size+2, signed.Head.Size)
	caSigner, err := s.CA().Signer(ctx)
	require.NoError(t, err)
	require.NoError(t, tlog.VerifyHead(caSigner.Public(), qrdbsdk.SystemTenantID+"/"+tlog.LogIssuance, signed.Head),
		"the issuance checkpoint verifies under the server's CA key")
}
