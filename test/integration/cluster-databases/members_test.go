//go:build integration && raft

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

// Package clusterdatabases proves that every member of a clustered xkmsd
// reads and writes the named databases. Its members, three and one that joins
// later, run through xkmsd's own start in the test process, each with a data directory, loopback
// ports and a barrier of its own.
package clusterdatabases

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/jeremyhahn/go-qrdb/sdk/go/testutil/qrdbdharness"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/server"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/firstbootca"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

const (
	memberCount    = 3
	rootCommonName = "cluster-databases test root CA"

	// startBudget bounds the start of a member, featureBudget the time a new
	// cluster takes to accept what that start creates, and settleBudget the
	// time a record takes to reach a member or a write to find a leader. All
	// are failure bounds: each wait ends as soon as its condition holds.
	// featureBudget is the longest, since a new cluster activates its
	// features one after the other, each with writes that reach the disk of
	// a majority, and the verifiable log is not among the first.
	startBudget   = 3 * time.Minute
	featureBudget = 6 * time.Minute
	settleBudget  = time.Minute
)

// member is one xkmsd of the cluster. srv is nil while it is stopped.
// standIn is the node that set up the member's barrier: it holds the member's
// place in the cluster until the member's first start.
type member struct {
	id         int
	cfg        *config.Config
	passphrase []byte
	standIn    *qrdbnode.Node
	cert       *qrdbdharness.KeyPair // of its place in the cluster
	joinPort   int                   // of the stand-in that signs for a member that joins later
	srv        *server.Server
}

// newMembers returns three configured members whose barriers are set up. None
// of them has started; their stand-ins form the cluster.
func newMembers(t *testing.T, raftCA *clusterCA, jwtKey string) []*member {
	t.Helper()
	pki := t.TempDir()
	ports, err := qrdbdharness.ReserveUDPPorts(memberCount)
	require.NoError(t, err)

	peers := make([]string, memberCount)
	addrs := make([]string, memberCount)
	identities := make([]string, memberCount)
	certs := make([]*qrdbdharness.KeyPair, memberCount)
	for i := range memberCount {
		name := "member-" + strconv.Itoa(i+1)
		certs[i], err = raftCA.Issue(filepath.Join(pki, name),
			qrdbdharness.WithSubject(name, "raft"), qrdbdharness.WithServerAuth())
		require.NoError(t, err)
		identity, err := qrdbnode.MemberIdentityFromPEM(certs[i].CertPEM)
		require.NoError(t, err)
		addrs[i] = net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[i]))
		peers[i] = fmt.Sprintf("%d=%s", i+1, addrs[i])
		identities[i] = fmt.Sprintf("%d=%s", i+1, identity)
	}

	members := make([]*member, memberCount)
	for i := range members {
		others := append(append([]string{}, identities[:i]...), identities[i+1:]...)
		raftFiles := writeRaftFiles(t, raftCA.CA, certs[i])
		m := &member{id: i + 1, passphrase: []byte(fmt.Sprintf("barrier of member %d", i+1)), cert: certs[i]}
		m.cfg = memberConfig(t, jwtKey)
		m.cfg.Cluster = config.ClusterConfig{
			Enabled:          true,
			NodeID:           uint64(m.id),
			ShardID:          1,
			RaftAddress:      addrs[i],
			ListenAddress:    addrs[i],
			Peers:            strings.Join(peers, ","),
			MemberIdentities: strings.Join(others, ","),
			RaftTLS:          raftFiles,
		}
		members[i] = m
	}
	t.Cleanup(func() { stopAll(t, members) })
	setUpBarriers(t, members, raftCA)
	return members
}

// writeRaftFiles writes one member's Raft certificate, key and trust anchor
// to files, the form cluster.raft_tls takes.
func writeRaftFiles(t *testing.T, raftCA *qrdbdharness.CA, cert *qrdbdharness.KeyPair) config.RaftTLSConfig {
	t.Helper()
	dir := t.TempDir()
	files := config.RaftTLSConfig{
		CACertFile: filepath.Join(dir, "ca.pem"),
		CertFile:   filepath.Join(dir, "cert.pem"),
		KeyFile:    filepath.Join(dir, "key.pem"),
	}
	require.NoError(t, os.WriteFile(files.CACertFile, raftCA.CertPEM, 0o600))
	require.NoError(t, os.WriteFile(files.CertFile, cert.CertPEM, 0o600))
	require.NoError(t, os.WriteFile(files.KeyFile, cert.KeyPEM, 0o600))
	return files
}

// memberConfig returns what a member needs to start, without its cluster
// identity: the REST listener serves its sealed window.
func memberConfig(t *testing.T, jwtKey string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	return &config.Config{
		Server: config.ServerConfig{
			Host:     "127.0.0.1",
			RESTPort: freeTCPPort(t),
			GRPCPort: freeTCPPort(t),
			QUICPort: freeTCPPort(t),
			MCPPort:  freeTCPPort(t),
		},
		Protocols: config.ProtocolsConfig{REST: true},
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
		Datastore: config.DatastoreConfig{Path: filepath.Join(dir, "data")},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: "passphrase"},
		CA:        firstbootca.Config(rootCommonName),
		Default:   config.DefaultConfig("software"),
		Backends: config.BackendsConfig{
			Software: &config.SoftwareConfig{Enabled: true, Path: filepath.Join(dir, "software")},
		},
	}
}

// setUpBarriers initializes each member's barrier in its data directory, with
// a passphrase of its own. The start of xkmsd takes no passphrase, so
// stand-ins with the members' own cluster identities do it; they start
// together, since a node's start waits for a leader.
func setUpBarriers(t *testing.T, members []*member, raftCA *clusterCA) {
	t.Helper()
	errs := make([]error, len(members))
	var wg sync.WaitGroup
	for i, m := range members {
		wg.Go(func() { errs[i] = m.startStandIn(t.Context(), raftCA) })
	}
	wg.Wait()
	require.NoError(t, errors.Join(errs...))
	require.NoError(t, awaitFeatures(t.Context(), members[0].standIn))
}

// startStandIn starts the member's stand-in, which sets up its barrier. A
// member with a join port has the cluster's CA key and signs for the members
// that join later.
func (m *member) startStandIn(ctx context.Context, raftCA *clusterCA) error {
	// The bound ends with the start, not with this function: a node may keep
	// its context for as long as it runs.
	ctx, cancel := context.WithCancel(ctx)
	defer time.AfterFunc(startBudget, cancel).Stop()
	cluster := m.cfg.Cluster
	topology := embeddednode.ClusterOptions{
		Enabled:     true,
		NodeID:      cluster.NodeID,
		RaftAddress: cluster.RaftAddress,
		Peers:       cluster.Peers,
	}
	addrs, err := topology.Members()
	if err != nil {
		return err
	}
	cfg := &qrdbsdk.DaemonConfig{
		Raft: qrdbsdk.DaemonRaftConfig{
			DataDir:          m.cfg.Datastore.Path,
			ShardID:          cluster.ShardID,
			ReplicaID:        cluster.NodeID,
			RaftAddress:      cluster.RaftAddress,
			ListenAddress:    cluster.RaftAddress,
			MemberIdentities: cluster.MemberIdentities,
			Join:             cluster.Join,
		},
		Databases: []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "pebble"}},
		Seal:      qrdbsdk.DaemonSealConfig{Enabled: true, Strategy: "passphrase"},
	}
	opts := []qrdbnode.NodeOption{
		qrdbnode.WithLogger(slog.New(slog.DiscardHandler)),
		qrdbnode.WithRaftMTLS(&qrdbnode.RaftMTLSConfig{
			CACert: raftCA.CertPEM, Cert: m.cert.CertPEM, Key: m.cert.KeyPEM,
		}),
		qrdbnode.WithSealPassphrase(m.passphrase),
		operatorOption(),
	}
	if m.joinPort != 0 {
		cfg.ClusterJoin.Enabled = true
		cfg.ClusterJoin.ListenHost = "127.0.0.1"
		cfg.ClusterJoin.ListenPort = m.joinPort
		opts = append(opts, qrdbnode.WithClusterCAMaterial(raftCA.CertPEM, raftCA.keyPEM))
	}
	m.standIn, err = qrdbnode.NewClusteredNode(ctx, cfg, addrs, nil, opts...)
	return err
}

// stopAll stops what still runs of the cluster, together: a member that stops
// after the other two waits for a leader that does not come.
func stopAll(t *testing.T, members []*member) {
	t.Helper()
	var wg sync.WaitGroup
	for _, m := range members {
		wg.Go(func() {
			m.closeStandIn(t)
			m.stop(t)
		})
	}
	wg.Wait()
}

// closeStandIn closes the member's stand-in, if it still has one. The last
// stand-ins of a cluster to close have no quorum left for their closing
// writes, so an error is logged only: the barrier is on disk by then, and the
// unseal in startMember fails if it is not.
func (m *member) closeStandIn(t *testing.T) {
	t.Helper()
	if m.standIn == nil {
		return
	}
	if err := m.standIn.Close(); err != nil {
		t.Logf("close of the stand-in of member %d: %v", m.id, err)
	}
	m.standIn = nil
}

// awaitFeatures returns once the cluster creates a database on Raft and a
// verifiable log, the two things the first start of a member creates. A new
// cluster refuses each until every member has recorded that it supports it;
// the cluster keeps the record, so the members started later find it.
func awaitFeatures(ctx context.Context, node *qrdbnode.Node) error {
	ctx, cancel := context.WithTimeout(ctx, featureBudget)
	defer cancel()
	ctx, err := node.ServiceContext(ctx)
	if err != nil {
		return err
	}
	if err := retryUntilDone(ctx, func() error {
		_, err := node.Client().Database().CreateDatabase(ctx,
			qrdbtransport.CreateDatabaseRequest{Name: "cluster-setup", Backend: "raft"})
		var exists *qrdbsdk.DBAlreadyExistsError
		if errors.As(err, &exists) {
			return nil
		}
		return err
	}); err != nil {
		return fmt.Errorf("the cluster creates no database on Raft: %w", err)
	}
	const setupLog = "cluster-setup-log"
	if err := retryUntilDone(ctx, func() error {
		_, err := node.Client().Vlog().VlogCreate(ctx,
			&vlogwire.CreateRequest{Log: setupLog, Origin: setupLog})
		if err == nil {
			return nil
		}
		// An attempt that timed out may have created it.
		logs, listErr := node.Client().Vlog().VlogList(ctx, &vlogwire.ListRequest{})
		if listErr == nil && logs != nil && slices.Contains(logs.Logs, setupLog) {
			return nil
		}
		return err
	}); err != nil {
		return fmt.Errorf("the cluster creates no verifiable log: %w", err)
	}
	return nil
}

// pollMember retries do, which asks a member, until it succeeds, and fails the
// test with the message and the last error when the budget ends first. It runs
// do in the test's own goroutine with a context that ends with the budget, so
// no attempt still uses a member when the test goes on to stop it.
func pollMember(t *testing.T, budget time.Duration, do func(context.Context) error, format string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	require.NoErrorf(t, retryUntilDone(ctx, func() error { return do(ctx) }), format, args...)
}

// retryUntilDone calls do until it succeeds, and returns its last error when
// ctx ends first. An attempt that ctx cut short says only that, so the error
// of the one before it comes with it.
func retryUntilDone(ctx context.Context, do func() error) error {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var last error
	for {
		err := do()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return errors.Join(last, err)
		}
		last = err
		select {
		case <-ctx.Done():
			return last
		case <-tick.C:
		}
	}
}

// TestRetryUntilDoneEndsWithItsLastAttempt holds what pollMember promises: an
// attempt the deadline finds running has returned before the wait does, and
// the error of the attempt before it is kept. The race detector sees an
// attempt that runs in another goroutine.
func TestRetryUntilDoneEndsWithItsLastAttempt(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	refused := errors.New("refused")
	attempts, running := 0, false
	err := retryUntilDone(ctx, func() error {
		running = true
		defer func() { running = false }()
		attempts++
		if attempts == 1 {
			return refused
		}
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		return ctx.Err()
	})
	require.False(t, running, "an attempt outlived the wait")
	require.Equal(t, 2, attempts)
	require.ErrorIs(t, err, refused)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// startMember starts the member in place of its stand-in and unseals it
// through its sealed window. A member's start ends only when the cluster has
// a leader, so the other two members or their stand-ins must run.
func startMember(t *testing.T, m *member) {
	t.Helper()
	m.closeStandIn(t)
	ctx, cancel := context.WithTimeout(t.Context(), startBudget)
	defer cancel()
	unsealed := make(chan error, 1)
	go func() { unsealed <- unseal(ctx, m) }()
	srv, err := server.New(m.cfg, server.WithBootContext(ctx))
	if err != nil {
		cancel()
	}
	m.srv = srv
	require.NoError(t, errors.Join(err, <-unsealed), "start of member %d", m.id)
}

// unseal gives the member its passphrase through its sealed window.
func unseal(ctx context.Context, m *member) error {
	client, err := xkmsdtest.SealedWindowClient(ctx, filepath.Join(m.cfg.Datastore.Path, "unified-tls", "cert.pem"))
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	return xkmsdtest.UnsealBarrier(ctx, client,
		fmt.Sprintf("https://127.0.0.1:%d", m.cfg.Server.RESTPort), m.passphrase)
}

// stop shuts the member down; a member that is stopped already stays so.
func (m *member) stop(t *testing.T) {
	t.Helper()
	if m.srv == nil {
		return
	}
	srv := m.srv
	m.srv = nil
	assert.NoError(t, srv.Shutdown(), "shutdown of member %d", m.id)
}

// freeTCPPort returns a loopback port nothing listens on.
func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

// writeJWTPublicKey writes the key the members' authenticator verifies
// session tokens with; the server has no start without an authenticator.
func writeJWTPublicKey(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "jwt.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))
	return path
}
