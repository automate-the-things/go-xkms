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

package nodebackup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/jeremyhahn/go-qrdb/sdk/go/testutil/qrdbdharness"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/server"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/firstbootca"
	"github.com/jeremyhahn/go-xkms/pkg/trust/bootstrap"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

// bootConfig configures a standalone node on dataDir. Everything the test
// itself needs (socket, software keys, JWT key) lies outside dataDir.
func bootConfig(t *testing.T, dataDir string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	jwtKey := filepath.Join(dir, "jwt.pem")
	require.NoError(t, os.WriteFile(jwtKey, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))

	return &config.Config{
		Server:    config.ServerConfig{Host: "127.0.0.1"},
		Protocols: config.ProtocolsConfig{Unix: true},
		Unix:      config.UnixConfig{SocketPath: filepath.Join(dir, "xkms.sock")},
		Logging:   config.LoggingConfig{Level: "error", Format: "json"},
		TLS: config.TLSConfig{
			Enabled:              true,
			ServerCN:             "localhost",
			IncludeLocalhostSANs: true,
			ClientAuth:           "verify",
		},
		Auth: config.AuthConfig{
			Enabled: true,
			Type:    "jwt",
			JWT: &config.JWTConfig{
				PublicKeyFile: jwtKey,
				Issuer:        "test-issuer",
				Audience:      []string{"test-audience"},
			},
		},
		Datastore: config.DatastoreConfig{Path: dataDir},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: "none"},
		CA:        firstbootca.Config("nodebackup-test"),
		Default:   config.DefaultConfig("software"),
		Backends: config.BackendsConfig{
			Software: &config.SoftwareConfig{Enabled: true, Path: filepath.Join(dir, "software")},
		},
	}
}

// TestInventory_CoversEveryEntryOfABootedNode opens a standalone node, then
// boots a first-boot server on the same data directory, and requires every
// entry left on disk to be store-owned or in Inventory: after the bare node
// stops, while the server runs and after it stops.
func TestInventory_CoversEveryEntryOfABootedNode(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	dataDir := t.TempDir()
	cfg := bootConfig(t, dataDir)
	node, _, err := embeddednode.OpenEmbeddedNode(context.Background(), embeddednode.EmbeddedNodeOptions{
		Config: cfg,
		Logger: slog.New(slog.DiscardHandler),
	})
	require.NoError(t, err)
	require.NoError(t, node.Close())
	bare, err := Collect(dataDir)
	require.NoError(t, err)
	assert.Empty(t, bare, "a bare node writes store-owned entries only")

	hn, err := server.StartHostNode(server.HostNodeConfig{Config: cfg})
	require.NoError(t, err)
	stopped := false
	defer func() {
		if !stopped {
			assert.NoError(t, hn.Server.Shutdown())
		}
	}()
	running, err := Collect(dataDir)
	require.NoError(t, err)
	assert.Contains(t, running, Entry{Name: "admin-cert.pem", Class: Carried})
	assert.Contains(t, running, Entry{Name: "admin-key.pem", Class: Carried})

	stopped = true
	require.NoError(t, hn.Server.Shutdown())
	after, err := Collect(dataDir)
	require.NoError(t, err)
	assert.Subset(t, after, running)
}

// startHost boots a server on cfg as xkmsd does and stops it when the test
// ends.
func startHost(t *testing.T, cfg *config.Config) *server.HostNode {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	hn, err := server.StartHostNode(server.HostNodeConfig{Config: cfg})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, hn.Server.Shutdown()) })
	return hn
}

// collectNames is Collect's answer for dataDir, by name.
func collectNames(t *testing.T, dataDir string) []string {
	t.Helper()
	entries, err := Collect(dataDir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	return names
}

// freePort reserves a loopback TCP port from the kernel.
func freePort(t *testing.T) int {
	t.Helper()
	ports, err := qrdbdharness.ReserveTCPPorts(1)
	require.NoError(t, err)
	return ports[0]
}

// TestInventory_PackagedDirectories proves "keys" and "certs" by the package
// files that create them: every directory they make below the data directory
// is in Inventory.
func TestInventory_PackagedDirectories(t *testing.T) {
	const packaged = "/var/lib/xkms/"
	for _, file := range []string{"systemd/xkms.tmpfiles", "openrc/xkms"} {
		t.Run(file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "deploy", file))
			require.NoError(t, err)
			dataDir := t.TempDir()
			for _, field := range strings.Fields(string(data)) {
				if name, ok := strings.CutPrefix(field, packaged); ok {
					require.NoError(t, os.Mkdir(filepath.Join(dataDir, name), 0o700))
				}
			}
			assert.Equal(t, []string{"certs", "keys"}, collectNames(t, dataDir))
		})
	}
}

// TestInventory_ServerWriters boots a server with the PIN subsystem, the
// unified REST listener and the Noise bootstrap listener on, and requires
// what each one writes. Without a barrier the bootstrap keys are files.
func TestInventory_ServerWriters(t *testing.T) {
	dataDir := t.TempDir()
	cfg := bootConfig(t, dataDir)
	cfg.Barrier = config.BarrierConfig{}
	cfg.PIN = config.PINConfig{Enabled: true, Strategy: "software"}
	cfg.Protocols.REST = true
	cfg.Server.RESTPort = freePort(t)
	cfg.Protocols.Noise = true
	cfg.Server.NoisePort = freePort(t)
	hn := startHost(t, cfg)
	require.NoError(t, hn.Server.Start())

	want := []string{"bootstrap-noise-p256.key", "pin", "unified-tls"}
	if bootstrap.EnsureSuiteAvailable(bootstrap.SuiteNoiseNK) == nil {
		want = append(want, "bootstrap-noise-x25519.key")
	}
	for _, name := range want {
		require.Eventually(t, func() bool {
			_, err := os.Lstat(filepath.Join(dataDir, name))
			return err == nil
		}, 30*time.Second, 20*time.Millisecond, name)
	}
	assert.Subset(t, collectNames(t, dataDir), want)
}

// TestInventory_OfflineCADirectories boots a server whose root is offline: it
// writes its signing requests, and reads the certificates the operator puts
// beside them, which first boot then issues the administrator under.
func TestInventory_OfflineCADirectories(t *testing.T) {
	const rootCN = "nodebackup offline root"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: rootCN},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	rootFile := filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(rootFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))

	dataDir := t.TempDir()
	cfg := bootConfig(t, dataDir)
	cfg.CA = ca.DefaultMultiIdentityCAConfigWithIntermediate()
	cfg.CA.Identity[0].Subject = ca.Subject{CommonName: rootCN}
	cfg.CA.Identity[0].Keys = nil
	cfg.CA.Identity[0].CertificateFile = rootFile
	endorsementCN := cfg.CA.Identity[2].Subject.CommonName
	startHost(t, cfg)
	require.Contains(t, collectNames(t, dataDir), "offline-ca-requests")

	requests, err := filepath.Glob(filepath.Join(dataDir, "offline-ca-requests", "*.csr.pem"))
	require.NoError(t, err)
	require.NotEmpty(t, requests)
	issued := filepath.Join(dataDir, "offline-ca-issued")
	require.NoError(t, os.Mkdir(issued, 0o700))
	for i, path := range requests {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		block, _ := pem.Decode(data)
		require.NotNil(t, block)
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		require.NoError(t, err)
		child := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(i) + 2),
			Subject:               csr.Subject,
			NotBefore:             time.Now().Add(-time.Minute),
			NotAfter:              time.Now().AddDate(5, 0, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			MaxPathLenZero:        true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		if csr.Subject.CommonName == endorsementCN {
			child.UnknownExtKeyUsage = []asn1.ObjectIdentifier{ca.OIDTCGKpEKCertificate}
		}
		der, err := x509.CreateCertificate(rand.Reader, child, root, csr.PublicKey, key)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(issued, filepath.Base(path)+".crt"),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	}
	require.Eventually(t, func() bool {
		_, err := os.Lstat(filepath.Join(dataDir, "admin-cert.pem")) // written last
		return err == nil
	}, 60*time.Second, 50*time.Millisecond, "the server imports what offline-ca-issued holds")
	assert.Subset(t, collectNames(t, dataDir), []string{"offline-ca-issued", "offline-ca-requests"})
}

// TestInventory_AuditTrail boots a server on a remote datastore, which keeps
// its audit trail in the data directory, then writes that trail past its
// rotation size with the same logger.
func TestInventory_AuditTrail(t *testing.T) {
	dataDir := t.TempDir()
	t.Run("server", func(t *testing.T) {
		cfg := bootConfig(t, dataDir)
		cfg.Barrier = config.BarrierConfig{}
		// The bootstrap listener is the one protocol the embedded node does
		// not serve, so the one a remote datastore leaves.
		cfg.Protocols = config.ProtocolsConfig{Noise: true}
		cfg.Server.NoisePort = freePort(t)
		// The CA keeps its issuance log in the embedded node.
		cfg.CA = nil
		cfg.Datastore.Mode = "remote"
		cfg.Datastore.Engine = "memory"
		cfg.Datastore.Remote = remoteNode(t)
		cfg.TLS.CertFile = cfg.Datastore.Remote.TLS.CertFile
		cfg.TLS.KeyFile = cfg.Datastore.Remote.TLS.KeyFile
		startHost(t, cfg)
		assert.Contains(t, collectNames(t, dataDir), "audit-events.ndjson")
	})

	trail, err := qrdbsdk.NewAuditFileLogger(filepath.Join(dataDir, "audit-events.ndjson"))
	require.NoError(t, err)
	filler := strings.Repeat("x", 1<<20)
	for i := range 110 {
		require.NoError(t, trail.Emit(context.Background(), qrdbsdk.NodeAuditEvent{
			Timestamp:  time.Now(),
			Action:     fmt.Sprintf("rotate-%d", i),
			Attributes: map[string]any{"filler": filler},
		}))
	}
	names := collectNames(t, dataDir)
	require.NoError(t, trail.Close())
	assert.Contains(t, names, "audit-events.ndjson.lock")
	assert.True(t, slices.ContainsFunc(names, func(name string) bool {
		archive, err := filepath.Match("audit-events-*.ndjson", name)
		return err == nil && archive
	}), "a rotated trail is in %v", names)
}

// TestInventory_EmbeddedCLIWriter runs xkmsctl in embedded mode on the packaged
// key directory: it keeps its key-use trail beside that directory, and so in
// the node's data directory.
func TestInventory_EmbeddedCLIWriter(t *testing.T) {
	work := t.TempDir()
	dataDir := filepath.Join(work, "data")
	require.NoError(t, os.Mkdir(dataDir, 0o700))
	bin := filepath.Join(work, "xkmsctl")
	buildCommand(t, "xkmsctl", bin)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	generate := exec.CommandContext(ctx, bin, "--transport", "embedded",
		"--key-dir", filepath.Join(dataDir, "keys"),
		"key", "generate", "trail-key", "--key-algorithm", "ecdsa")
	generate.Dir = work
	generate.Env = append(os.Environ(), "HOME="+work)
	output, err := generate.CombinedOutput()
	require.NoError(t, err, "%s", output)

	assert.Equal(t, []string{"keys", "keys.key-use-audit"}, collectNames(t, dataDir))
	assert.FileExists(t, filepath.Join(dataDir, "keys.key-use-audit", "key-use-audit.log"))
}

// TestInventory_DaemonWriters runs the daemon binary: `xkmsd init` writes the
// CA bundle and the SPKI pin, and the daemon keeps its ACME server's state
// under the data directory when acme.data_dir is unset.
func TestInventory_DaemonWriters(t *testing.T) {
	const pin = "nodebackup-test-pin"
	work := t.TempDir()
	dataDir := filepath.Join(work, "data")
	require.NoError(t, os.Mkdir(dataDir, 0o700))
	bin := filepath.Join(work, "xkmsd")
	buildCommand(t, "xkmsd", bin)

	authority, err := qrdbdharness.NewCA(work)
	require.NoError(t, err)
	serving, err := authority.Issue(work, qrdbdharness.WithSubject("localhost", ""), qrdbdharness.WithServerAuth())
	require.NoError(t, err)
	restPort, acmePort := freePort(t), freePort(t)
	configFile := filepath.Join(work, "xkmsd.yaml")
	require.NoError(t, os.WriteFile(configFile, fmt.Appendf(nil, daemonConfig,
		restPort, dataDir, filepath.Join(work, "software"), acmePort, serving.CertPath, serving.KeyPath), 0o600))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	initialize := exec.CommandContext(ctx, bin, "init", "--config", configFile, "--data-dir", dataDir,
		"--hostname", "localhost", "--admin-factor", "mtls")
	initialize.Dir = work
	initialize.Env = append(os.Environ(), "XKMS_SO_PIN="+pin)
	output, err := initialize.CombinedOutput()
	require.NoError(t, err, "%s", output)
	assert.Subset(t, collectNames(t, dataDir), []string{"ca-bundle.pem", "spki-pin.txt"})

	log, err := os.Create(filepath.Join(work, "xkmsd.log"))
	require.NoError(t, err)
	defer func() { assert.NoError(t, log.Close()) }()
	daemon := exec.CommandContext(ctx, bin, "-config", configFile)
	daemon.Dir = work
	daemon.Stdout, daemon.Stderr = log, log
	daemon.Cancel = func() error { return daemon.Process.Signal(syscall.SIGTERM) }
	daemon.WaitDelay = 30 * time.Second
	require.NoError(t, daemon.Start())
	defer func() {
		cancel()
		_ = daemon.Wait() // the signal's own exit status
		if t.Failed() {
			tail, err := os.ReadFile(log.Name())
			assert.NoError(t, err)
			t.Logf("xkmsd: %s", tail[max(0, len(tail)-4096):])
		}
	}()

	client, err := xkmsdtest.SealedWindowClient(ctx, filepath.Join(dataDir, "unified-tls", "cert.pem"))
	require.NoError(t, err)
	require.NoError(t, xkmsdtest.OpenBarrier(ctx, client, fmt.Sprintf("https://localhost:%d", restPort), []byte(pin)))
	require.Eventually(t, func() bool {
		_, err := os.Lstat(filepath.Join(dataDir, "acme"))
		return err == nil
	}, time.Minute, 50*time.Millisecond, "the daemon starts its ACME server")
	assert.Subset(t, collectNames(t, dataDir), []string{"acme", "ca-bundle.pem", "spki-pin.txt", "unified-tls"})
}

// buildCommand builds cmd/<name> into bin with the tags and the race setting of
// this test binary, so the packages both need are compiled once.
func buildCommand(t *testing.T, name, bin string) {
	t.Helper()
	info, ok := debug.ReadBuildInfo()
	require.True(t, ok)
	args := []string{"build", "-buildvcs=false", "-o", bin}
	for _, setting := range info.Settings {
		if (setting.Key == "-tags" || setting.Key == "-race") && setting.Value != "" {
			args = append(args, setting.Key+"="+setting.Value)
		}
	}
	build := exec.Command("go", append(args, "github.com/jeremyhahn/go-xkms/cmd/"+name)...)
	output, err := build.CombinedOutput()
	require.NoError(t, err, "%s", output)
}

// daemonConfig is an xkmsd configuration with the ACME server on. Its verbs
// are the REST port, the data directory, the software backend's directory,
// the ACME port and the ACME listener's certificate and key.
const daemonConfig = `server:
  host: "localhost"
  rest_port: %[1]d
protocols:
  unix: false
  rest: true
tls:
  enabled: true
  server_cn: localhost
  min_version: TLS1.3
  client_auth: verify
  client_cas: ["%[2]s/ca-bundle.pem"]
auth:
  enabled: true
  type: composite
ca:
  enabled: true
  identity:
    - subject:
        cn: "nodebackup root"
        organization: "XKMS Tests"
      valid: 10
      keys:
        - algorithm: "ECDSA"
          ecc-curve: "P-256"
          key_type: "CA"
      keystore-type: "software"
      is-root: true
  selected-ca: 0
  default-validity-days: 365
logging:
  level: info
  format: json
datastore:
  engine: file
  path: "%[2]s"
default_backend: software
backends:
  software:
    enabled: true
    path: "%[3]s"
barrier:
  enabled: true
  strategy: passphrase
acme:
  enabled: true
  https_addr: "127.0.0.1:%[4]d"
  external_url: "https://localhost:%[4]d"
  caa_identities: ["localhost"]
  keystore_backend: software
  challenges:
    http01: true
  tls:
    cert_file: "%[5]s"
    key_file: "%[6]s"
`

// remoteNode starts a go-qrdb node on loopback with authentication off and
// returns the datastore configuration that dials it.
func remoteNode(t *testing.T) config.DatastoreRemoteConfig {
	t.Helper()
	certDir := t.TempDir()
	authority, err := qrdbdharness.NewCA(certDir)
	require.NoError(t, err)
	serving, err := authority.Issue(certDir, qrdbdharness.WithSubject("node", ""), qrdbdharness.WithServerAuth())
	require.NoError(t, err)
	servingCert, err := serving.TLSCertificate()
	require.NoError(t, err)
	client, err := authority.Issue(certDir, qrdbdharness.WithSubject("xkms", ""))
	require.NoError(t, err)

	daemon := &qrdbsdk.DaemonConfig{}
	daemon.Auth.Enabled = qrdbsdk.BoolPtr(false)
	daemon.Raft.DataDir = t.TempDir()
	daemon.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	daemon.Protocols.GRPC = true
	daemon.Server.Host = "127.0.0.1"
	daemon.Server.GRPCPort = freePort(t)
	res, err := embeddednode.NewNode(context.Background(), &embeddednode.NodeOptions{
		QRDB:   daemon,
		Logger: slog.New(slog.DiscardHandler),
		ServerOptions: []qrdbserver.ServerOption{qrdbserver.WithServerTLS(&tls.Config{
			Certificates: []tls.Certificate{servingCert},
			ClientCAs:    authority.Pool,
			ClientAuth:   tls.VerifyClientCertIfGiven,
			MinVersion:   tls.VersionTLS13,
		})},
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, res.Node.Close()) })
	return config.DatastoreRemoteConfig{
		Transport: "grpc",
		Address:   res.Node.Server().GRPCAddr(),
		TLS: config.TLSConfig{
			Enabled:  true,
			CAFile:   authority.CertPath,
			CertFile: client.CertPath,
			KeyFile:  client.KeyPath,
		},
	}
}

func TestCollect_ReturnsPresentEntriesWithTheirClass(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"pin", "tpm2-keys", "unified-tls", "pebble"} {
		require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0o700))
	}
	for _, name := range []string{"audit-events.ndjson", "audit-events-2026-12-23-000.ndjson"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0o600))
	}

	got, err := Collect(dir)
	require.NoError(t, err)
	assert.Equal(t, []Entry{
		{Name: "audit-events-2026-12-23-000.ndjson", Class: Carried},
		{Name: "audit-events.ndjson", Class: Carried},
		{Name: "pin", Class: Carried, Dir: true},
		{Name: "tpm2-keys", Class: HostBound, Dir: true},
		{Name: "unified-tls", Class: Regenerated, Dir: true},
	}, got)
}

func TestCollect_UnknownEntryIsRefused(t *testing.T) {
	t.Run("name not in the table", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dir, "pin"), 0o700))
		path := filepath.Join(dir, "new-state.json")
		require.NoError(t, os.WriteFile(path, nil, 0o600))

		got, err := Collect(dir)
		var unknown *UnknownEntryError
		require.ErrorAs(t, err, &unknown)
		assert.Equal(t, path, unknown.Path)
		assert.ErrorContains(t, err, "new-state.json")
		assert.Nil(t, got)
	})
	t.Run("table name on a symlink", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "pin")
		require.NoError(t, os.Symlink(t.TempDir(), path))

		_, err := Collect(dir)
		var unknown *UnknownEntryError
		require.ErrorAs(t, err, &unknown)
		assert.Equal(t, path, unknown.Path)
		assert.Equal(t, os.ModeSymlink, unknown.Mode)
	})
	t.Run("missing data directory", func(t *testing.T) {
		_, err := Collect(filepath.Join(t.TempDir(), "absent"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func TestCollect_VTPMStateIsRefused(t *testing.T) {
	for _, name := range []string{"vtpm", "vtpm-run"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			require.NoError(t, os.Mkdir(path, 0o700))

			got, err := Collect(dir)
			var vtpm *VTPMStateError
			require.ErrorAs(t, err, &vtpm)
			assert.Equal(t, path, vtpm.Path)
			assert.ErrorContains(t, err, name)
			assert.Nil(t, got)
		})
	}
}
