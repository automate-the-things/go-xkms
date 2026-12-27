// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

//go:build raft

package embeddednode

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	clusterenroll "github.com/jeremyhahn/go-qrdb/sdk/go/clusterenroll"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/jeremyhahn/go-qrdb/sdk/go/testutil/qrdbdharness"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errResolver is a sentinel returned by the failing resolver below.
var errResolver = errors.New("resolver exploded")

// TestNewNode_MultiNodeConsultsResolver verifies that a multi-node membership
// routes inter-node mTLS through the injected resolver. This is the seam that
// lets hardware-backed strategies (TPM-attested ACME, PKCS#11/TPM2 node keys)
// live in the daemon that owns the CA, instead of inside node construction.
//
// The resolver returns an error so the test asserts the wiring without
// standing up a Raft transport.
func TestNewNode_MultiNodeConsultsResolver(t *testing.T) {
	var (
		called      bool
		gotMembers  map[uint64]string
		expectPeers = "1=10.0.0.1:9001,2=10.0.0.2:9001"
	)

	opts := &NodeOptions{
		QRDB:   newTestQRDBConfig(),
		Logger: testLogger(),
		Cluster: ClusterOptions{
			Enabled: true,
			NodeID:  1,
			Peers:   expectPeers,
		},
		RaftMTLSResolver: func(_ context.Context, members map[uint64]string) (*qrdbnode.RaftMTLSConfig, *clusterenroll.Advertiser, error) {
			called = true
			gotMembers = members
			return nil, nil, errResolver
		},
	}

	res, err := NewNode(t.Context(), opts)

	require.Error(t, err)
	assert.Nil(t, res)
	assert.ErrorIs(t, err, errResolver, "resolver failure must abort node construction")
	assert.True(t, called, "multi-node cluster must consult the mTLS resolver")
	assert.Equal(t, map[uint64]string{
		1: "10.0.0.1:9001",
		2: "10.0.0.2:9001",
	}, gotMembers)
}

// TestNewNode_SingleNodeSkipsResolver verifies a single-node cluster does NOT
// provision peer certificates: it uses an in-process transport that needs
// none. Calling the resolver here would force operators of single-node
// deployments through a needless enrollment.
//
// Construction is expected to fail past this point (no real engine), so the
// assertion is on the resolver never being consulted.
func TestNewNode_SingleNodeSkipsResolver(t *testing.T) {
	called := false

	cfg := newTestQRDBConfig()
	// NewClusteredNode does not consult ctx until after it has opened its
	// Raft data directory, so a shared "./data" default (relative to the
	// test binary's working directory) would leave real WAL/snapshot files
	// behind in the package source tree. An isolated TempDir keeps this test
	// from writing to the host.
	cfg.Raft.DataDir = t.TempDir()

	opts := &NodeOptions{
		QRDB:   cfg,
		Logger: testLogger(),
		Cluster: ClusterOptions{
			Enabled: true,
			NodeID:  1,
			Peers:   "1=10.0.0.1:9001",
		},
		RaftMTLSResolver: func(context.Context, map[uint64]string) (*qrdbnode.RaftMTLSConfig, *clusterenroll.Advertiser, error) {
			called = true
			return nil, nil, errResolver
		},
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel() // abort engine startup; the resolver decision happens first
	_, _ = NewNode(ctx, opts)

	assert.False(t, called, "single-node cluster must not provision peer mTLS")
}

// TestNewNode_RejectsMalformedMembership verifies membership parsing failures
// abort before any engine work, surfacing the typed peer error.
func TestNewNode_RejectsMalformedMembership(t *testing.T) {
	opts := &NodeOptions{
		QRDB:   newTestQRDBConfig(),
		Logger: testLogger(),
		Cluster: ClusterOptions{
			Enabled: true,
			Peers:   "not-a-peer",
		},
	}

	res, err := NewNode(t.Context(), opts)

	require.Error(t, err)
	assert.Nil(t, res)
	var typed *MemberFormatError
	assert.True(t, errors.As(err, &typed), "expected MemberFormatError, got %T", err)
}

// TestNewNode_StandaloneStillServedByRaftBuild verifies the raft-tagged
// build's NewNode still serves an unclustered configuration (Cluster.Enabled
// false, the zero value) by delegating straight to go-qrdb's
// NewStandaloneNode, exactly like the non-raft build does. A raft binary
// must still boot single-node without a Raft membership.
//
// The config supplies no persistent data directory, so go-qrdb rejects it
// before opening any storage -- proving the standalone branch is reachable
// from this build without paying for a real engine boot.
func TestNewNode_StandaloneStillServedByRaftBuild(t *testing.T) {
	cfg := newTestQRDBConfig()
	cfg.Raft.DataDir = ""

	opts := &NodeOptions{
		QRDB:   cfg,
		Logger: testLogger(),
	}

	res, err := NewNode(t.Context(), opts)

	require.Error(t, err)
	assert.Nil(t, res)
	var configErr *qrdbnode.ConfigError
	require.True(t, errors.As(err, &configErr), "expected go-qrdb ConfigError, got %T", err)
	assert.Equal(t, "raft.data_dir", configErr.Field)
}

// TestNewNode_MultiNodeRequiresResolver verifies a multi-node membership with
// no RaftMTLSResolver fails with ErrNilRaftMTLSResolver: there is no built-in
// path that would write a cluster CA key to disk (go-xkms#1381).
func TestNewNode_MultiNodeRequiresResolver(t *testing.T) {
	opts := &NodeOptions{
		QRDB:   newTestQRDBConfig(),
		Logger: testLogger(),
		Cluster: ClusterOptions{
			Enabled: true,
			NodeID:  1,
			Peers:   "1=10.0.0.1:9001,2=10.0.0.2:9001",
		},
	}

	res, err := NewNode(t.Context(), opts)

	assert.Nil(t, res)
	require.ErrorIs(t, err, ErrNilRaftMTLSResolver)
}

// errOptionsRecorded is what a recording constructor returns instead of a
// node, so no engine starts.
var errOptionsRecorded = errors.New("node options recorded")

// optionConstructor names the go-qrdb constructor a functional option came
// from: "node.WithLogger" for the closure WithLogger returns.
func optionConstructor(opt any) string {
	fn := runtime.FuncForPC(reflect.ValueOf(opt).Pointer())
	if fn == nil {
		return "<unknown>"
	}
	name := fn.Name()
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	// Strip the closure suffixes: WithX.func1, WithX.func1.1.
	parts := strings.Split(name, ".")
	for len(parts) > 2 && (strings.HasPrefix(parts[len(parts)-1], "func") || isDigits(parts[len(parts)-1])) {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, ".")
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

func optionConstructors(opts []qrdbnode.NodeOption) []string {
	names := make([]string, 0, len(opts))
	for _, o := range opts {
		names = append(names, optionConstructor(o))
	}
	return names
}

// recordStandaloneOptions replaces the standalone constructor for the test
// and returns the option names it is called with. The caller must not be a
// parallel test.
func recordStandaloneOptions(t *testing.T) *[]string {
	t.Helper()
	orig := newStandaloneNode
	t.Cleanup(func() { newStandaloneNode = orig })
	var got []string
	newStandaloneNode = func(_ context.Context, _ *qrdbsdk.DaemonConfig, _ []qrdbserver.ServerOption, opts ...qrdbnode.NodeOption) (*qrdbnode.Node, error) {
		got = optionConstructors(opts)
		return nil, errOptionsRecorded
	}
	return &got
}

// TestNewNode_StandalonePassesEveryNodeOption checks the option list at the
// go-qrdb constructor: the caller's options and the service principal.
func TestNewNode_StandalonePassesEveryNodeOption(t *testing.T) {
	got := recordStandaloneOptions(t)

	_, err := NewNode(t.Context(), &NodeOptions{
		QRDB:        newTestQRDBConfig(),
		Logger:      testLogger(),
		NodeOptions: []qrdbnode.NodeOption{qrdbnode.WithLogger(testLogger())},
	})

	require.ErrorIs(t, err, errOptionsRecorded)
	assert.ElementsMatch(t, []string{"node.WithLogger", "node.WithServicePrincipal"}, *got)
}

// TestNewNode_ClusteredPassesEveryNodeOption checks the option list at the
// go-qrdb constructor of a multi-node cluster: the caller's options, the
// service principal, the Raft mTLS material and the key delivery decrypter.
func TestNewNode_ClusteredPassesEveryNodeOption(t *testing.T) {
	orig := newClusteredNode
	t.Cleanup(func() { newClusteredNode = orig })
	var got []string
	newClusteredNode = func(_ context.Context, _ *qrdbsdk.DaemonConfig, _ map[uint64]string, _ []qrdbserver.ServerOption, opts ...qrdbnode.NodeOption) (*qrdbnode.Node, error) {
		got = optionConstructors(opts)
		return nil, errOptionsRecorded
	}
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	dec, err := hpke.NewDHKEMPrivateKey(priv)
	require.NoError(t, err)

	_, err = NewNode(t.Context(), &NodeOptions{
		QRDB:        newTestQRDBConfig(),
		Logger:      testLogger(),
		NodeOptions: []qrdbnode.NodeOption{qrdbnode.WithLogger(testLogger())},
		Cluster: ClusterOptions{
			Enabled: true,
			NodeID:  1,
			Peers:   "1=10.0.0.1:9001,2=10.0.0.2:9001",
		},
		RaftMTLSResolver: func(context.Context, map[uint64]string) (*qrdbnode.RaftMTLSConfig, *clusterenroll.Advertiser, error) {
			return &qrdbnode.RaftMTLSConfig{}, nil, nil
		},
		KeyDeliveryResolver: func(context.Context, *qrdbnode.RaftMTLSConfig) (hpke.PrivateKey, error) {
			return dec, nil
		},
	})

	require.ErrorIs(t, err, errOptionsRecorded)
	assert.ElementsMatch(t, []string{
		"node.WithLogger",
		"node.WithServicePrincipal",
		"node.WithRaftMTLS",
		"node.WithKeyDeliveryDecrypter",
	}, got)
}

// TestNewNode_FailedBuildStopsTheAdvertiser proves every failure after the
// resolver started the enrollment advertiser stops it: the caller gets no
// NodeResult to stop it through. A stopped advertiser has destroyed its Noise
// key, which is how the test tells, without a second dial to a port another
// process may have taken.
func TestNewNode_FailedBuildStopsTheAdvertiser(t *testing.T) {
	orig := newClusteredNode
	t.Cleanup(func() { newClusteredNode = orig })
	newClusteredNode = func(context.Context, *qrdbsdk.DaemonConfig, map[uint64]string, []qrdbserver.ServerOption, ...qrdbnode.NodeOption) (*qrdbnode.Node, error) {
		return nil, errOptionsRecorded
	}
	ca, err := qrdbdharness.NewCA(t.TempDir())
	require.NoError(t, err)

	for name, tt := range map[string]struct {
		resolverErr error
		delivery    KeyDeliveryResolver
		want        error
	}{
		"the resolver fails after starting it": {resolverErr: errResolver, want: errResolver},
		"key delivery fails": {
			delivery: func(context.Context, *qrdbnode.RaftMTLSConfig) (hpke.PrivateKey, error) {
				return nil, errKeyDeliveryTest
			},
			want: errKeyDeliveryTest,
		},
		"the node build fails": {want: errOptionsRecorded},
	} {
		t.Run(name, func(t *testing.T) {
			port, err := qrdbdharness.ReserveTCPPort()
			require.NoError(t, err)
			adv, err := clusterenroll.StartAnchorAdvertiser(ca.CertPEM, clusterenroll.AdvertiseOptions{
				NoiseHost: "127.0.0.1",
				NoisePort: port,
			}, t.TempDir(), testLogger())
			require.NoError(t, err)
			t.Cleanup(adv.Stop)
			require.NotEmpty(t, adv.NoisePublicKey(), "the advertiser is running")

			res, err := NewNode(t.Context(), &NodeOptions{
				QRDB:   newTestQRDBConfig(),
				Logger: testLogger(),
				Cluster: ClusterOptions{
					Enabled: true,
					NodeID:  1,
					Peers:   "1=10.0.0.1:9001,2=10.0.0.2:9001",
				},
				RaftMTLSResolver: func(context.Context, map[uint64]string) (*qrdbnode.RaftMTLSConfig, *clusterenroll.Advertiser, error) {
					return &qrdbnode.RaftMTLSConfig{}, adv, tt.resolverErr
				},
				KeyDeliveryResolver: tt.delivery,
			})

			require.ErrorIs(t, err, tt.want)
			assert.Nil(t, res)
			assert.Empty(t, adv.NoisePublicKey(), "the advertiser must not outlive the failed build")
		})
	}
}

// TestNewNode_BuiltNodeKeepsTheAdvertiser is the other side: a build that
// succeeds hands the running advertiser to the caller.
func TestNewNode_BuiltNodeKeepsTheAdvertiser(t *testing.T) {
	orig := newClusteredNode
	t.Cleanup(func() { newClusteredNode = orig })
	built := &qrdbnode.Node{}
	newClusteredNode = func(context.Context, *qrdbsdk.DaemonConfig, map[uint64]string, []qrdbserver.ServerOption, ...qrdbnode.NodeOption) (*qrdbnode.Node, error) {
		return built, nil
	}
	ca, err := qrdbdharness.NewCA(t.TempDir())
	require.NoError(t, err)
	port, err := qrdbdharness.ReserveTCPPort()
	require.NoError(t, err)
	adv, err := clusterenroll.StartAnchorAdvertiser(ca.CertPEM, clusterenroll.AdvertiseOptions{
		NoiseHost: "127.0.0.1",
		NoisePort: port,
	}, t.TempDir(), testLogger())
	require.NoError(t, err)
	t.Cleanup(adv.Stop)

	res, err := NewNode(t.Context(), &NodeOptions{
		QRDB:   newTestQRDBConfig(),
		Logger: testLogger(),
		Cluster: ClusterOptions{
			Enabled: true,
			NodeID:  1,
			Peers:   "1=10.0.0.1:9001,2=10.0.0.2:9001",
		},
		RaftMTLSResolver: func(context.Context, map[uint64]string) (*qrdbnode.RaftMTLSConfig, *clusterenroll.Advertiser, error) {
			return &qrdbnode.RaftMTLSConfig{}, adv, nil
		},
	})

	require.NoError(t, err)
	assert.Same(t, built, res.Node)
	assert.Same(t, adv, res.Advertiser)
	assert.NotEmpty(t, adv.NoisePublicKey(), "the caller stops it")
}

// clusterFormationBudget bounds how long the three-replica cluster below may
// take to elect a leader and replicate one write. It is a failure bound, not a
// pacing interval: the waits return as soon as their condition holds.
const clusterFormationBudget = 2 * time.Minute

// raftReplica is one member of the in-process test cluster: its replica ID,
// Raft address and transport certificate.
type raftReplica struct {
	id   uint64
	addr string
	cert *qrdbdharness.KeyPair
}

// newRaftReplicas issues one leaf certificate per replica from a shared test
// CA and reserves one loopback UDP port per replica for its Raft transport.
func newRaftReplicas(t *testing.T, n int) (*qrdbdharness.CA, []raftReplica) {
	t.Helper()
	pki := t.TempDir()
	ca, err := qrdbdharness.NewCA(pki)
	require.NoError(t, err)
	ports, err := qrdbdharness.ReserveUDPPorts(n)
	require.NoError(t, err)

	replicas := make([]raftReplica, n)
	for i := range replicas {
		id := uint64(i + 1)
		name := "node-" + strconv.FormatUint(id, 10)
		kp, err := ca.Issue(filepath.Join(pki, name),
			qrdbdharness.WithSubject(name, "raft"), qrdbdharness.WithServerAuth())
		require.NoError(t, err)
		replicas[i] = raftReplica{id: id, addr: "127.0.0.1:" + strconv.Itoa(ports[i]), cert: kp}
	}
	return ca, replicas
}

// raftReplicaConfig returns the go-qrdb config of one replica: the local
// engine config plus its Raft identity and the transport identities of every
// other member, derived from their certificates as an operator would.
func raftReplicaConfig(t *testing.T, self raftReplica, replicas []raftReplica) *qrdbsdk.DaemonConfig {
	t.Helper()
	var identities []string
	for _, r := range replicas {
		if r.id == self.id {
			continue
		}
		identity, err := qrdbnode.MemberIdentityFromPEM(r.cert.CertPEM)
		require.NoError(t, err)
		identities = append(identities, strconv.FormatUint(r.id, 10)+"="+identity)
	}

	cfg := newLocalQRDBConfig(t)
	cfg.Raft.ReplicaID = self.id
	cfg.Raft.RaftAddress = self.addr
	cfg.Raft.ListenAddress = self.addr
	cfg.Raft.MemberIdentities = strings.Join(identities, ",")
	return cfg
}

// TestNewNode_FormsClusterOverRaftMTLS proves the clustered path end to end:
// three replicas built through NewNode, each handed its own certificate from
// one CA by the injected resolver, form a cluster over the mutually
// authenticated Raft transport and replicate a write to every member.
func TestNewNode_FormsClusterOverRaftMTLS(t *testing.T) {
	ca, replicas := newRaftReplicas(t, 3)
	peers := make([]string, len(replicas))
	for i, r := range replicas {
		peers[i] = strconv.FormatUint(r.id, 10) + "=" + r.addr
	}

	// A founder's shard start does not wait for its peers, but building the
	// replicas concurrently is how a real cluster comes up. Options are built
	// on the test goroutine because the helpers may fail the test.
	opts := make([]*NodeOptions, len(replicas))
	for i, r := range replicas {
		cert := r.cert
		opts[i] = &NodeOptions{
			QRDB:   raftReplicaConfig(t, r, replicas),
			Logger: testLogger(),
			Cluster: ClusterOptions{
				Enabled:     true,
				NodeID:      r.id,
				RaftAddress: r.addr,
				Peers:       strings.Join(peers, ","),
			},
			RaftMTLSResolver: func(_ context.Context, members map[uint64]string) (*qrdbnode.RaftMTLSConfig, *clusterenroll.Advertiser, error) {
				if len(members) != len(replicas) {
					return nil, nil, errResolver
				}
				return &qrdbnode.RaftMTLSConfig{CACert: ca.CertPEM, Cert: cert.CertPEM, Key: cert.KeyPEM}, nil, nil
			},
		}
	}

	results := make([]*NodeResult, len(replicas))
	errs := make([]error, len(replicas))
	var wg sync.WaitGroup
	for i := range replicas {
		wg.Go(func() {
			results[i], errs[i] = NewNode(context.Background(), opts[i])
		})
	}
	wg.Wait()
	for _, res := range results {
		if res == nil {
			continue
		}
		// Replicas close one after another, so the last ones lose quorum
		// and may report it; teardown is not under test here.
		t.Cleanup(func() {
			if err := res.Node.Close(); err != nil {
				t.Logf("close replica: %v", err)
			}
		})
	}
	require.NoError(t, errors.Join(errs...))

	ctx, cancel := context.WithTimeout(t.Context(), clusterFormationBudget)
	defer cancel()

	// Any member accepts the write once a leader is elected: a follower
	// forwards it to the leader.
	require.Eventually(t, func() bool {
		for _, res := range results {
			if res.Node.Client().KV().Put(ctx, "embeddednode/cluster-probe", []byte("formed")) == nil {
				return true
			}
		}
		return false
	}, clusterFormationBudget, 50*time.Millisecond, "the cluster never committed a write")

	// A replica can refuse reads for a while after the cluster commits its
	// first write (go-qrdb v0.59 holds service until the replica has read the
	// cluster seal records once). The test waits for each replica to answer
	// the ordinary way and matches no error: every replica's read is retried
	// until it succeeds or the formation deadline passes, and at the deadline
	// the test fails with the last error of each replica that never answered.
	got := make([][]byte, len(results))
	lastErr := make([]error, len(results))
	answered := make([]bool, len(results))
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for pending := len(results); pending > 0; {
		for i, res := range results {
			if answered[i] {
				continue
			}
			v, err := res.Node.Client().KV().Get(ctx, "embeddednode/cluster-probe")
			if err != nil {
				// A read cut short by the deadline itself says nothing about
				// the replica; keep the error it last answered with.
				if ctx.Err() == nil {
					lastErr[i] = err
				}
				continue
			}
			got[i], answered[i], lastErr[i] = v, true, nil
			pending--
		}
		if pending == 0 {
			break
		}
		select {
		case <-ctx.Done():
			var silent []string
			for i := range results {
				if answered[i] {
					continue
				}
				reason := "no read returned before the deadline"
				if lastErr[i] != nil {
					reason = lastErr[i].Error()
				}
				silent = append(silent, fmt.Sprintf("replica %d: %s", replicas[i].id, reason))
			}
			t.Fatalf("%d of %d replicas never answered the read within the formation budget:\n%s",
				len(silent), len(results), strings.Join(silent, "\n"))
		case <-poll.C:
		}
	}
	for i := range results {
		assert.Equal(t, "formed", string(got[i]), "replica %d", replicas[i].id)
	}
}
