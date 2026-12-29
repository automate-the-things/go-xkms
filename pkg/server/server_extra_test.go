// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.

package server

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	unixapi "github.com/jeremyhahn/go-xkms/pkg/api/unix"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// ============================================================================
// Tests — QRDBNodeError
// ============================================================================

func TestQRDBNodeError_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("disk full")
	e := &QRDBNodeError{Stage: "new qrdb node", Err: inner}

	assert.Contains(t, e.Error(), "new qrdb node")
	assert.Contains(t, e.Error(), "disk full")
	assert.ErrorIs(t, e, inner)
}

// ============================================================================
// Tests — ErrSealBackendNotConfigured
// ============================================================================

func TestErrSealBackendNotConfigured_Error(t *testing.T) {
	e := &ErrSealBackendNotConfigured{Strategy: "pkcs11"}
	assert.Contains(t, e.Error(), "pkcs11")
	assert.Contains(t, e.Error(), "not configured")
}

// ============================================================================
// Tests — sealKeyAttributesFor
// ============================================================================

func TestSealKeyAttributesFor(t *testing.T) {
	attrs := sealKeyAttributesFor("software")
	require.NotNil(t, attrs)
	assert.Equal(t, sealKeyCN, attrs.CN)
	assert.Equal(t, "software", string(attrs.StoreType))
}

// ============================================================================
// Tests — server ACME accessor methods
// ============================================================================

func TestServer_CA_NilByDefault(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	assert.Nil(t, server.CA())
}

func TestServer_Backend_NilForMissingName(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	assert.Nil(t, server.Backend("nonexistent"))
}

func TestServer_Backend_NotNilForSoftware(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.Backend("software"))
}

func TestServer_Logger_NotNil(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	assert.NotNil(t, server.Logger())
}

func TestServer_CreateStorage_ACME_Accessor(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	store, err := server.CreateStorage("test-acme")
	require.NoError(t, err)
	assert.NotNil(t, store)
}

// ============================================================================
// Tests — FactorRegistry
// ============================================================================

func TestServer_FactorRegistry_NotNil(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	// FactorRegistry is always initialized during New() with the hardware
	// factor backends (PIV, PKCS#11, FIDO2, mTLS).
	assert.NotNil(t, server.FactorRegistry())
}

// ============================================================================
// Tests — loadNoiseStaticKey
// ============================================================================

func TestLoadNoiseStaticKey_GeneratesEphemeral(t *testing.T) {
	// A build that cannot run Noise has no Noise key to load; assert that
	// contract instead of the one below, which presumes the suite exists.
	if !noiseRunnable() {
		requireNoiseRefused(t, newMinimalServer(t, &config.Config{}))
		return
	}

	s := newMinimalServer(t, &config.Config{})

	key, err := s.loadNoiseStaticKey()
	require.NoError(t, err)
	assert.NotNil(t, key)
}

func TestLoadNoiseStaticKey_FromPersistedFile_ReadError(t *testing.T) {
	// "blocker" is a regular file, not a directory, so reading a path
	// underneath it fails with something other than "not found" -- the
	// no-barrier loader must surface that as a typed file-read error rather
	// than silently generating an ephemeral key.
	tmpDir := t.TempDir()
	blocker := filepath.Join(tmpDir, "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("not a directory"), 0600))

	cfg := &config.Config{Datastore: config.DatastoreConfig{Path: filepath.Join(blocker, "data")}}
	s := newMinimalServer(t, cfg)

	_, err := s.loadNoiseStaticKey()
	if !noiseRunnable() {
		requireNoiseRefused(t, s)
		return
	}
	require.Error(t, err)
	var errFileRead *ErrFileRead
	assert.True(t, errors.As(err, &errFileRead))
}

// ============================================================================
// Tests — initializeQRDBStorage default/invalid transport
// ============================================================================

// config.Validate already rejects an unrecognized datastore.remote.transport
// (the "invalid datastore.remote.transport" check), so this cannot reach
// New() with "ftp" any more -- see TestNew_QRDBStorageFailure_WrapsAsErrServiceInit
// for that Validate-level rejection. This exercises initializeQRDBStorage's
// own remote-transport-dispatch error directly, using newMinimalServer to
// construct the server without going through New()/Validate. The dispatch
// itself is datastore.DialRemote's (pkg/datastore, reached through
// datastore.Open), exercised directly (with datastore.TransportOptions) in
// pkg/datastore/remote_test.go.
func TestInitializeQRDBStorage_InvalidTransport(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{
			Mode:   "remote",
			Remote: config.DatastoreRemoteConfig{Transport: "ftp"}, // unsupported transport
		},
	}
	s := newMinimalServer(t, cfg)

	err := s.initializeQRDBStorage()
	require.Error(t, err)
	var backendErr *datastore.ErrUnsupportedStorageBackend
	require.True(t, errors.As(err, &backendErr), "error must unwrap to *datastore.ErrUnsupportedStorageBackend, got %T", err)
}

// ============================================================================
// Tests — getBuildVersion
// ============================================================================

// ============================================================================
// Tests — buildXKMSQRDBConfig cluster branch
// ============================================================================

// TestBuildXKMSQRDBConfig_StandaloneUsesMemory exercises the path where no
// storage path is configured (DataDir == "") so the inner backend becomes
// "memory".
func TestBuildXKMSQRDBConfig_StandaloneUsesMemory(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: ""}, // triggers the memory-engine fallback
	}
	s := newMinimalServer(t, cfg)
	qcfg := s.buildXKMSQRDBConfig()
	require.NotNil(t, qcfg)
	require.Len(t, qcfg.Databases, 1)
	assert.Equal(t, "memory", qcfg.Databases[0].Backend)
}

// TestBuildXKMSQRDBConfig_UnixSocket proves the Unix socket is mapped onto the
// node's TLS unix listener: the configured path is kept, an empty one falls
// back to the documented default, and a disabled socket stays off.
func TestBuildXKMSQRDBConfig_UnixSocket(t *testing.T) {
	tests := []struct {
		name       string
		socketPath string
		wantPath   string
	}{
		{name: "configured path", socketPath: "/run/xkms/custom.sock", wantPath: "/run/xkms/custom.sock"},
		{name: "default path", socketPath: "", wantPath: unixapi.DefaultSocketPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{
				Protocols: config.ProtocolsConfig{Unix: true},
				Unix:      config.UnixConfig{SocketPath: tt.socketPath},
				Datastore: config.DatastoreConfig{Path: t.TempDir()},
			}
			qcfg := newMinimalServer(t, cfg).buildXKMSQRDBConfig()
			assert.True(t, qcfg.Protocols.Unix)
			assert.Equal(t, tt.wantPath, qcfg.Unix.SocketPath)
		})
	}

	t.Run("disabled socket stays off", func(t *testing.T) {
		cfg := &config.Config{
			Protocols: config.ProtocolsConfig{Noise: true},
			Unix:      config.UnixConfig{SocketPath: "/run/xkms/custom.sock"},
			Datastore: config.DatastoreConfig{Path: t.TempDir()},
		}
		qcfg := newMinimalServer(t, cfg).buildXKMSQRDBConfig()
		assert.False(t, qcfg.Protocols.Unix)
	})
}

// TestBuildXKMSQRDBConfig_ClusterFields exercises the Cluster.Enabled branch
// that maps the cluster config onto the qrdb Raft config, one setting at a
// time. It walks config.ClusterConfig itself, so a setting added there and
// not mapped fails here.
func TestBuildXKMSQRDBConfig_ClusterFields(t *testing.T) {
	fields := map[string]struct {
		set  func(*config.ClusterConfig)
		got  func(*qrdbsdk.DaemonConfig) any
		want any
	}{
		"NodeID": {
			set:  func(c *config.ClusterConfig) { c.NodeID = 42 },
			got:  func(q *qrdbsdk.DaemonConfig) any { return q.Raft.ReplicaID },
			want: uint64(42),
		},
		"ShardID": {
			set:  func(c *config.ClusterConfig) { c.ShardID = 7 },
			got:  func(q *qrdbsdk.DaemonConfig) any { return q.Raft.ShardID },
			want: uint64(7),
		},
		"DeploymentID": {
			set:  func(c *config.ClusterConfig) { c.DeploymentID = 99 },
			got:  func(q *qrdbsdk.DaemonConfig) any { return q.Raft.DeploymentID },
			want: uint64(99),
		},
		"RaftAddress": {
			set:  func(c *config.ClusterConfig) { c.RaftAddress = "10.0.0.1:63001" },
			got:  func(q *qrdbsdk.DaemonConfig) any { return q.Raft.RaftAddress },
			want: "10.0.0.1:63001",
		},
		"ListenAddress": {
			set:  func(c *config.ClusterConfig) { c.ListenAddress = "0.0.0.0:63001" },
			got:  func(q *qrdbsdk.DaemonConfig) any { return q.Raft.ListenAddress },
			want: "0.0.0.0:63001",
		},
		"Peers": {
			set:  func(c *config.ClusterConfig) { c.Peers = "1=10.0.0.1:63001" },
			got:  func(q *qrdbsdk.DaemonConfig) any { return q.Raft.Peers },
			want: "1=10.0.0.1:63001",
		},
		"MemberIdentities": {
			set:  func(c *config.ClusterConfig) { c.MemberIdentities = "2=spki:ab12,3=spki:cd34" },
			got:  func(q *qrdbsdk.DaemonConfig) any { return q.Raft.MemberIdentities },
			want: "2=spki:ab12,3=spki:cd34",
		},
		"Join": {
			set:  func(c *config.ClusterConfig) { c.Join = true },
			got:  func(q *qrdbsdk.DaemonConfig) any { return q.Raft.Join },
			want: true,
		},
	}
	// Fields that never reach the node config: Enabled is the switch proven
	// below, and the other two are resolved to PEM files by resolveRaftMTLS.
	elsewhere := map[string]bool{"Enabled": true, "RaftTLS": true, "RaftEnrollment": true}

	typ := reflect.TypeOf(config.ClusterConfig{})
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		if elsewhere[name] {
			continue
		}
		t.Run(name, func(t *testing.T) {
			field, ok := fields[name]
			require.True(t, ok, "cluster.%s is neither mapped here nor listed as resolved elsewhere", name)

			cfg := &config.Config{Cluster: config.ClusterConfig{Enabled: true}}
			field.set(&cfg.Cluster)
			assert.Equal(t, field.want, field.got(newMinimalServer(t, cfg).buildXKMSQRDBConfig()))

			cfg.Cluster.Enabled = false
			assert.NotEqual(t, field.want, field.got(newMinimalServer(t, cfg).buildXKMSQRDBConfig()),
				"a standalone node takes no cluster setting")
		})
	}
}

// oneMemberCluster is a running node that is its own shard leader, with the
// endpoints it publishes for its clients.
type oneMemberCluster struct {
	node       *qrdbnode.Node
	shardID    uint64
	rest, grpc string
}

// startOneMemberCluster starts a one-member cluster from the configuration
// xkmsd builds, serving REST and gRPC, with HTTP/3 on the REST port or not.
func startOneMemberCluster(t *testing.T, http3 bool) oneMemberCluster {
	t.Helper()
	ports := reserveLoopbackPorts(t, 2)
	cfg := createMinimalConfig(t)
	cfg.Protocols.REST = true
	cfg.Protocols.GRPC = true
	cfg.REST.HTTP3 = boolPtr(http3)
	cfg.Server.RESTPort = ports.port(0)
	cfg.Server.GRPCPort = ports.port(1)
	cfg.Cluster = config.ClusterConfig{Enabled: true, NodeID: 1, ShardID: 1, RaftAddress: "node1.example:63001"}

	s := testSealedWindowServer(t, cfg)
	qcfg := s.buildXKMSQRDBConfig()
	assert.Equal(t, http3, qcfg.Protocols.HTTP3Enabled())
	assert.False(t, qcfg.Protocols.QUIC)
	tlsCfg, err := s.buildUnifiedTLSConfig()
	require.NoError(t, err)

	ports.Release(t)
	node, err := qrdbnode.NewClusteredNode(context.Background(), qcfg,
		map[uint64]string{1: cfg.Cluster.RaftAddress},
		[]qrdbserver.ServerOption{qrdbserver.WithServerTLS(tlsCfg)}, serviceprincipal.Option())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })
	return oneMemberCluster{
		node:    node,
		shardID: qcfg.Raft.ShardID,
		rest:    net.JoinHostPort("node1.example", strconv.Itoa(ports.port(0))),
		grpc:    net.JoinHostPort("node1.example", strconv.Itoa(ports.port(1))),
	}
}

// TestBuildXKMSQRDBConfig_PublishedEndpoints asks a one-member cluster what it
// publishes for its clients: the Raft host with the REST port, which HTTP/3
// (xkms's QUIC API) shares, and with the gRPC port. go-qrdb's own QUIC
// listener stays off and is not published.
func TestBuildXKMSQRDBConfig_PublishedEndpoints(t *testing.T) {
	member := startOneMemberCluster(t, true)
	ctx, err := member.node.ServiceContext(context.Background())
	require.NoError(t, err)

	// The only member is its own leader, so the leader's endpoints are the
	// ones it published. It publishes them in the background once elected.
	published := func(p qrdbsdk.APIProtocol) (string, error) {
		return member.node.Client().Cluster().LeaderEndpoint(ctx, member.shardID, p)
	}
	var rest string
	require.Eventually(t, func() bool {
		rest, err = published(qrdbsdk.APIProtocolREST)
		return err == nil
	}, 30*time.Second, 50*time.Millisecond, "the member published no REST endpoint")
	assert.Equal(t, member.rest, rest)

	grpc, err := published(qrdbsdk.APIProtocolGRPC)
	require.NoError(t, err)
	assert.Equal(t, member.grpc, grpc)

	_, err = published(qrdbsdk.APIProtocolQUIC)
	var unknown *qrdbsdk.LeaderEndpointUnknownError
	require.ErrorAs(t, err, &unknown, "go-qrdb's own QUIC listener is not published")
}

// ============================================================================
// Tests — newQRDBAuditSink
// ============================================================================

// TestNewQRDBAuditSink_RingBuffer exercises the default (no file audit) path
// that returns an in-memory ring buffer.
func TestNewQRDBAuditSink_RingBuffer(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Audit: nil, // no audit config → ring buffer
		},
	}
	s := newMinimalServer(t, cfg)
	sink, err := s.newQRDBAuditSink()
	require.NoError(t, err)
	assert.NotNil(t, sink)
}

// TestNewQRDBAuditSink_FileLogger exercises the HMAC-chained file logger path
// when Auth.Audit is enabled with a valid temp-dir path.
func TestNewQRDBAuditSink_FileLogger(t *testing.T) {
	tmpDir := t.TempDir()
	auditPath := filepath.Join(tmpDir, "audit.log")

	cfg := &config.Config{
		Auth: config.AuthConfig{
			Audit: &config.AuditConfig{
				Enabled: true,
				Path:    auditPath,
			},
		},
	}
	s := newMinimalServer(t, cfg)
	sink, err := s.newQRDBAuditSink()
	require.NoError(t, err)
	assert.NotNil(t, sink)
}

// TestNewQRDBAuditSink_FileLogger_Error exercises the error return when the
// audit file path is in a non-existent directory (NewAuditFileLogger fails).
func TestNewQRDBAuditSink_FileLogger_Error(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Audit: &config.AuditConfig{
				Enabled: true,
				Path:    "/nonexistent-dir/no-such-subdir/audit.log",
			},
		},
	}
	s := newMinimalServer(t, cfg)
	_, err := s.newQRDBAuditSink()
	require.Error(t, err)
}

// ============================================================================
// Tests — loadClientCAsUnion
// ============================================================================

// TestLoadClientCAsUnion_EmptySlices returns nil pool with no error when all
// input path slices are empty.
func TestLoadClientCAsUnion_EmptySlices(t *testing.T) {
	pool, err := loadClientCAsUnion()
	require.NoError(t, err)
	assert.Nil(t, pool)
}

// TestLoadClientCAsUnion_EmptyStringsSkipped verifies that empty string paths
// within a slice are skipped without error.
func TestLoadClientCAsUnion_EmptyStringsSkipped(t *testing.T) {
	pool, err := loadClientCAsUnion([]string{"", ""})
	require.NoError(t, err)
	assert.Nil(t, pool)
}

// TestLoadClientCAsUnion_FileNotFound returns ErrFileRead when a path exists
// in a canonicalized form but the file is missing after canonicalization.
func TestLoadClientCAsUnion_FileNotFound(t *testing.T) {
	_, err := loadClientCAsUnion([]string{"/nonexistent/path/ca.pem"})
	require.Error(t, err)
	var e *ErrFileRead
	assert.True(t, errors.As(err, &e))
}

// TestLoadClientCAsUnion_InvalidPEM returns ErrCertParse when the CA file
// exists but contains no valid CERTIFICATE PEM block.
func TestLoadClientCAsUnion_InvalidPEM(t *testing.T) {
	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "bad-ca.pem")
	// Write data that is NOT a valid PEM-encoded certificate.
	require.NoError(t, os.WriteFile(caFile, []byte("not a valid pem block\n"), 0600))

	_, err := loadClientCAsUnion([]string{caFile})
	require.Error(t, err)
	var e *ErrCertParse
	assert.True(t, errors.As(err, &e))
}

// TestLoadClientCAsUnion_Dedup verifies that duplicate paths (after
// canonicalization) are only loaded once without error.
func TestLoadClientCAsUnion_Dedup(t *testing.T) {
	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "ca.pem")

	// Write a minimal self-signed CA PEM. We use a real cert so
	// AppendCertsFromPEM succeeds and added=true.
	certPEM, _ := generateTestCA(t)
	require.NoError(t, os.WriteFile(caFile, certPEM, 0600))

	pool, err := loadClientCAsUnion([]string{caFile, caFile})
	require.NoError(t, err)
	assert.NotNil(t, pool)
}

// ============================================================================
// Tests — canonicalizeCAPath
// ============================================================================

// TestCanonicalizeCAPath_ExistingFile returns the resolved (abs+symlink) path
// when the file actually exists.
func TestCanonicalizeCAPath_ExistingFile(t *testing.T) {
	tmpDir := t.TempDir()
	f := filepath.Join(tmpDir, "ca.pem")
	require.NoError(t, os.WriteFile(f, []byte("x"), 0600))

	got, err := canonicalizeCAPath(f)
	require.NoError(t, err)
	assert.NotEmpty(t, got)
}

// TestCanonicalizeCAPath_NonExistentFile returns the abs path (without error)
// when the file does not exist — this enables dedup before the read attempt.
func TestCanonicalizeCAPath_NonExistentFile(t *testing.T) {
	got, err := canonicalizeCAPath("/nonexistent/path/ca.pem")
	require.NoError(t, err)
	assert.Equal(t, "/nonexistent/path/ca.pem", got)
}
