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
// reads and writes the named databases. Its three members run through
// xkmsd's own start in the test process, each with a data directory, loopback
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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/jeremyhahn/go-qrdb/sdk/go/testutil/qrdbdharness"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/server"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/firstbootca"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

const (
	memberCount = 3

	// startBudget bounds the start of the members, and settleBudget the time
	// a record takes to reach a member or a write to find a leader. Both are
	// failure bounds: each wait ends as soon as its condition holds.
	startBudget  = 3 * time.Minute
	settleBudget = time.Minute
)

// member is one xkmsd of the cluster. srv is nil while it is stopped.
type member struct {
	id         int
	cfg        *config.Config
	passphrase []byte
	srv        *server.Server
}

// startResult is what one member's start ended with.
type startResult struct {
	srv *server.Server
	err error
}

// newCluster starts a cluster of three members and stops it with the test.
func newCluster(t *testing.T) []*member {
	t.Helper()
	members := newMembers(t)
	startMembers(t, members...)
	return members
}

// newMembers returns three configured members whose barriers are set up and
// sealed; none of them runs.
func newMembers(t *testing.T) []*member {
	t.Helper()
	pki := t.TempDir()
	raftCA, err := qrdbdharness.NewCA(pki)
	require.NoError(t, err)
	ports, err := qrdbdharness.ReserveUDPPorts(memberCount)
	require.NoError(t, err)
	jwtKey := writeJWTPublicKey(t)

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
		raftFiles := writeRaftFiles(t, raftCA, certs[i])
		m := &member{id: i + 1, passphrase: []byte(fmt.Sprintf("barrier of member %d", i+1))}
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
	setUpBarriers(t, members, raftCA, certs)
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
		CA:        firstbootca.Config("cluster-databases test root CA"),
		Default:   config.DefaultConfig("software"),
		Backends: config.BackendsConfig{
			Software: &config.SoftwareConfig{Enabled: true, Path: filepath.Join(dir, "software")},
		},
	}
}

// setUpBarriers initializes each member's barrier in its data directory, with
// a passphrase of its own, and leaves it sealed. The start of xkmsd takes no
// passphrase, so nodes with the members' own cluster identities do it; they
// run together, since a node's start waits for a leader.
func setUpBarriers(t *testing.T, members []*member, raftCA *qrdbdharness.CA, certs []*qrdbdharness.KeyPair) {
	t.Helper()
	addrs := make(map[uint64]string, len(members))
	for _, m := range members {
		addrs[m.cfg.Cluster.NodeID] = m.cfg.Cluster.RaftAddress
	}
	nodes := make([]*qrdbnode.Node, len(members))
	errs := make([]error, len(members))
	var wg sync.WaitGroup
	for i, m := range members {
		wg.Go(func() {
			cluster := m.cfg.Cluster
			nodes[i], errs[i] = qrdbnode.NewClusteredNode(t.Context(), &qrdbsdk.DaemonConfig{
				Raft: qrdbsdk.DaemonRaftConfig{
					DataDir:          m.cfg.Datastore.Path,
					ShardID:          cluster.ShardID,
					ReplicaID:        cluster.NodeID,
					RaftAddress:      cluster.RaftAddress,
					ListenAddress:    cluster.RaftAddress,
					MemberIdentities: cluster.MemberIdentities,
				},
				Databases: []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "pebble"}},
				Seal:      qrdbsdk.DaemonSealConfig{Enabled: true, Strategy: "passphrase"},
			}, addrs, nil,
				qrdbnode.WithLogger(slog.New(slog.DiscardHandler)),
				qrdbnode.WithRaftMTLS(&qrdbnode.RaftMTLSConfig{
					CACert: raftCA.CertPEM, Cert: certs[i].CertPEM, Key: certs[i].KeyPEM,
				}),
				qrdbnode.WithSealPassphrase(m.passphrase),
				serviceprincipal.ClusteredOption())
		})
	}
	wg.Wait()
	createErr := errors.Join(errs...)
	if createErr == nil {
		createErr = awaitRaftDatabases(t.Context(), nodes[0])
	}
	for i, node := range nodes {
		if node == nil {
			continue
		}
		wg.Go(func() {
			// The last nodes to close have no quorum left for their closing
			// writes. The barrier is on disk by then, and the unseal in
			// startMembers fails if it is not.
			if err := node.Close(); err != nil {
				t.Logf("close of the node that set up barrier %d: %v", i+1, err)
			}
		})
	}
	wg.Wait()
	require.NoError(t, createErr)
}

// awaitRaftDatabases returns once the cluster creates a database on Raft. A
// new cluster refuses that until each member has recorded that it supports
// it; the cluster keeps the record, so the members started later find it.
func awaitRaftDatabases(ctx context.Context, node *qrdbnode.Node) error {
	ctx, cancel := context.WithTimeout(ctx, settleBudget)
	defer cancel()
	ctx, err := node.ServiceContext(ctx)
	if err != nil {
		return err
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		_, err := node.Client().Database().CreateDatabase(ctx,
			qrdbtransport.CreateDatabaseRequest{Name: "cluster-setup", Backend: "raft"})
		var exists *qrdbsdk.DBAlreadyExistsError
		if err == nil || errors.As(err, &exists) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the cluster creates no database on Raft: %w", err)
		case <-tick.C:
		}
	}
}

// startMembers starts the given members together, since a member waits for a
// leader before its start ends, unseals each through its sealed window and
// stops them with the test.
func startMembers(t *testing.T, members ...*member) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), startBudget)
	defer cancel()

	started := make([]chan startResult, len(members))
	unsealed := make([]chan error, len(members))
	for i, m := range members {
		started[i], unsealed[i] = make(chan startResult, 1), make(chan error, 1)
		go func() {
			srv, err := server.New(m.cfg, server.WithBootContext(ctx))
			started[i] <- startResult{srv: srv, err: err}
		}()
		go func() { unsealed[i] <- unseal(ctx, m) }()
	}
	// Every start is collected before anything may fail the test, so that no
	// member outlives it.
	results := make([]startResult, len(members))
	for i, m := range members {
		results[i] = <-started[i]
		if results[i].srv != nil {
			m.srv = results[i].srv
			t.Cleanup(func() { m.stop(t) })
		}
		if results[i].err != nil {
			cancel()
		}
	}
	var failed error
	for i, m := range members {
		if err := errors.Join(results[i].err, <-unsealed[i]); err != nil {
			failed = errors.Join(failed, fmt.Errorf("member %d: %w", m.id, err))
		}
	}
	require.NoError(t, failed)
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
	require.NoError(t, srv.Shutdown(), "shutdown of member %d", m.id)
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
