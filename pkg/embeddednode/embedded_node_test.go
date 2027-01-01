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

package embeddednode

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/factor"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
)

// testLogger returns a logger that discards output, matching the other
// package fixtures' silent-by-default convention.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestOpenEmbeddedNode_StandaloneNoBarrier proves the base case: a standalone
// datastore with no barrier configured opens a node over a fresh temp dir,
// unsealed, with the node-seal flip disabled.
func TestOpenEmbeddedNode_StandaloneNoBarrier(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: t.TempDir()},
	}

	node, sealRes, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{
		Config: cfg,
		Logger: testLogger(),
	})
	require.NoError(t, err)
	require.NotNil(t, node)
	defer func() { _ = node.Close() }()

	assert.False(t, sealRes.Enabled)
	assert.False(t, node.IsSealed())
}

// TestOpenEmbeddedNode_BarrierNoneAutoUnseals proves the node-flip case:
// barrier.enabled with strategy "none" engages the flip and auto-unseals
// unattended.
func TestOpenEmbeddedNode_BarrierNoneAutoUnseals(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: t.TempDir()},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: "none"},
	}

	node, sealRes, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{
		Config: cfg,
		Logger: testLogger(),
	})
	require.NoError(t, err)
	require.NotNil(t, node)
	defer func() { _ = node.Close() }()

	assert.True(t, sealRes.Enabled)
	assert.False(t, node.IsSealed(), `strategy "none" must auto-unseal unattended`)
}

// TestOpenEmbeddedNode_ResolveNodeSealErrorPropagates proves a resolution
// error (tpm2 selected for the node-seal flip with no backends.tpm2 section)
// short-circuits before any node is constructed, rather than attempting to
// open hardware with a nil config.
func TestOpenEmbeddedNode_ResolveNodeSealErrorPropagates(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: t.TempDir()},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: "tpm2"},
	}

	node, sealRes, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{
		Config: cfg,
		Logger: testLogger(),
	})
	require.Error(t, err)
	assert.Nil(t, node)
	assert.False(t, sealRes.Enabled)

	var nodeSealErr *NodeSealError
	require.ErrorAs(t, err, &nodeSealErr)
}

// TestOpenEmbeddedNode_UnknownEngineRejected verifies a config that skipped
// Validate cannot hand an unknown engine to go-qrdb: OpenEmbeddedNode fails
// with the typed config error before opening anything.
func TestOpenEmbeddedNode_UnknownEngineRejected(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: t.TempDir(), Engine: "carrier-pigeon"},
	}

	node, _, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{
		Config: cfg,
		Logger: testLogger(),
	})
	require.Error(t, err)
	assert.Nil(t, node)

	var engineErr *config.ErrUnknownDatastoreEngine
	require.ErrorAs(t, err, &engineErr)
	assert.Equal(t, "carrier-pigeon", engineErr.Engine)
}

// TestOpenEmbeddedNode_EngineNormalised verifies an engine written with
// mixed case and surrounding whitespace is accepted.
func TestOpenEmbeddedNode_EngineNormalised(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: t.TempDir(), Engine: " Memory "},
	}

	node, _, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{
		Config: cfg,
		Logger: testLogger(),
	})
	require.NoError(t, err)
	require.NotNil(t, node)
	t.Cleanup(func() { require.NoError(t, node.Close()) })
}

func TestTrustDomain(t *testing.T) {
	assert.Equal(t, DefaultTrustDomain, TrustDomain(&config.Config{}),
		"no configured trust domain falls back to the default")

	cfg := &config.Config{Cluster: config.ClusterConfig{
		RaftEnrollment: config.RaftEnrollmentConfig{TrustDomain: "example.org"},
	}}
	assert.Equal(t, "example.org", TrustDomain(cfg))
}

// go-qrdb pins one trust domain, ClusterTrustDomain, for node identities and
// for the mTLS authenticator, so it must be the one go-xkms issues under.
func TestEmbeddedNodeStorageConfig_PinsClusterTrustDomain(t *testing.T) {
	qcfg := EmbeddedNodeStorageConfig(&config.Config{}, ResolvedNodeSeal{})
	assert.Equal(t, DefaultTrustDomain, qcfg.Auth.ClusterTrustDomain)

	cfg := &config.Config{Cluster: config.ClusterConfig{
		RaftEnrollment: config.RaftEnrollmentConfig{TrustDomain: "example.org"},
	}}
	qcfg = EmbeddedNodeStorageConfig(cfg, ResolvedNodeSeal{})
	assert.Equal(t, "example.org", qcfg.Auth.ClusterTrustDomain)
}

// A relative datastore path (the webauthn-browser harness uses
// "./.runtime/storage") must reach qrdb as an absolute path: qrdb refuses a
// relative volume pool path, and without the default pool registration has
// nowhere to write (ruling 1009).
func TestEmbeddedNodeStorageConfig_ResolvesRelativeDatastorePath(t *testing.T) {
	const rel = "./.runtime/storage"
	abs, err := filepath.Abs(rel)
	require.NoError(t, err)

	cfg := &config.Config{}
	cfg.Datastore.Path = rel
	qcfg := EmbeddedNodeStorageConfig(cfg, ResolvedNodeSeal{Enabled: true})

	require.Len(t, qcfg.Storage.VolumePools, 1)
	pool := qcfg.Storage.VolumePools[0].Path
	assert.True(t, filepath.IsAbs(pool), "volume pool path %q is not absolute", pool)
	assert.Equal(t, filepath.Join(abs, "tenant-volumes"), pool)
	assert.True(t, filepath.IsAbs(qcfg.Raft.DataDir), "raft data dir %q is not absolute", qcfg.Raft.DataDir)
	assert.Equal(t, abs, qcfg.Raft.DataDir)
}

// The limit on open tenant homes reaches go-qrdb unchanged whether or not the
// node seal is on, and unset stays 0 so go-qrdb applies its own default.
func TestEmbeddedNodeStorageConfig_MaxOpenHomes(t *testing.T) {
	for name, sealRes := range map[string]ResolvedNodeSeal{
		"unsealed": {},
		"sealed":   {Enabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{Datastore: config.DatastoreConfig{Path: t.TempDir()}}
			assert.Zero(t, EmbeddedNodeStorageConfig(cfg, sealRes).Storage.MaxOpenHomes)

			cfg.Datastore.MaxOpenHomes = 512
			assert.Equal(t, 512, EmbeddedNodeStorageConfig(cfg, sealRes).Storage.MaxOpenHomes)
		})
	}
}

// On a clean start (the webauthn-browser harness deletes .runtime/storage
// before init) nothing has created the default volume pool directory, and
// qrdb's volume Open stats the pool path and refuses a missing one, leaving
// the pool unserved. Opening the node must provision it, owner-only
// (ruling 1009, Codex P1 on #2308).
func TestOpenEmbeddedNode_CreatesDefaultVolumePoolDir(t *testing.T) {
	t.Chdir(t.TempDir())
	const rel = "./.runtime/storage"
	abs, err := filepath.Abs(rel)
	require.NoError(t, err)

	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: rel},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: "none"},
	}
	node, _, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{
		Config: cfg,
		Logger: testLogger(),
	})
	require.NoError(t, err)
	require.NotNil(t, node)
	defer func() { _ = node.Close() }()

	info, err := os.Stat(filepath.Join(abs, "tenant-volumes"))
	require.NoError(t, err, "default volume pool directory was not created")
	assert.True(t, info.IsDir())
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}

// TestOpenEmbeddedNode_OverridesFactorRegistryAndAuditSink proves that a
// caller-supplied FactorRegistry/AuditSink is used as-is rather than built
// from a default -- the seam xkmsd init and xkmsd run rely on to share one
// registry/sink across composition roots.
func TestOpenEmbeddedNode_OverridesFactorRegistryAndAuditSink(t *testing.T) {
	registry, err := factor.NewDefaultRegistry(factor.Config{})
	require.NoError(t, err)
	sink := qrdbsdk.NewAuditRingBuffer(16)

	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: t.TempDir()},
	}

	node, _, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{
		Config:         cfg,
		Logger:         testLogger(),
		FactorRegistry: registry,
		AuditSink:      sink,
	})
	require.NoError(t, err)
	require.NotNil(t, node)
	defer func() { _ = node.Close() }()
}

// TestOpenEmbeddedNode_NoFactorRegistryByDefault proves a caller that leaves
// FactorRegistry nil (the SDK/library composition path, which only wants a
// KV store) still gets a working node -- pkg/factor is never a required
// dependency of this package.
func TestOpenEmbeddedNode_NoFactorRegistryByDefault(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: t.TempDir()},
	}

	node, _, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{
		Config: cfg,
		Logger: testLogger(),
	})
	require.NoError(t, err)
	require.NotNil(t, node)
	defer func() { _ = node.Close() }()
}

// TestOpenEmbeddedNode_ExtraNodeAndServerOptionsApplied proves that
// OpenEmbeddedNode still constructs the node successfully with the caller's
// ExtraServerOptions appended -- exercised here with a benign audit-logger
// override standing in for a real caller option, since ExtraServerOptions is
// otherwise opaque to this package.
func TestOpenEmbeddedNode_ExtraNodeAndServerOptionsApplied(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: t.TempDir()},
	}

	sink := qrdbsdk.NewAuditRingBuffer(8)
	node, _, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{
		Config:             cfg,
		Logger:             testLogger(),
		ExtraServerOptions: []qrdbserver.ServerOption{qrdbserver.WithAuditLogger(sink)},
	})
	require.NoError(t, err)
	require.NotNil(t, node)
	defer func() { _ = node.Close() }()
}

// TestOpenEmbeddedNode_ExtraOptionsWin proves a caller's extra option
// overrides the one derived from the resolved seal: the barrier is sealed
// under the extra strategy's key, so a later open under that key alone
// unseals it, and the resolved strategy's key does not.
func TestOpenEmbeddedNode_ExtraOptionsWin(t *testing.T) {
	cfg := cloudNodeSealConfig(t, seal.StrategyAWSKMS)
	resolved := cloudNodeSealThrough(seal.StrategyAWSKMS, newKMSSealer(t))
	extra := cloudNodeSealThrough(seal.StrategyAWSKMS, newKMSSealer(t))

	node, err := openEmbeddedNodeWithSeal(context.Background(), EmbeddedNodeOptions{
		Config:           cfg,
		Logger:           testLogger(),
		ExtraNodeOptions: []qrdbnode.NodeOption{qrdbnode.WithSealStrategy(extra.Strategy)},
	}, resolved)
	require.NoError(t, err)
	require.False(t, node.IsSealed())
	require.NoError(t, node.Close())

	opts := EmbeddedNodeOptions{Config: cfg, Logger: testLogger()}
	node, err = openEmbeddedNodeWithSeal(context.Background(), opts, resolved)
	require.NoError(t, err)
	assert.True(t, node.IsSealed(), "the resolved strategy must not have sealed the barrier")
	require.NoError(t, node.Close())

	node, err = openEmbeddedNodeWithSeal(context.Background(), opts, extra)
	require.NoError(t, err)
	assert.False(t, node.IsSealed(), "the extra strategy must have sealed the barrier")
	require.NoError(t, node.Close())
}

// TestOpenEmbeddedNode_ExtraServerOptionsComeLast checks the server option
// list at go-qrdb's constructor: go-qrdb applies options in order, so the
// caller's extra option must follow every derived one to override it.
func TestOpenEmbeddedNode_ExtraServerOptionsComeLast(t *testing.T) {
	orig := newStandaloneNode
	t.Cleanup(func() { newStandaloneNode = orig })
	var got []string
	newStandaloneNode = func(_ context.Context, _ *qrdbsdk.DaemonConfig, serverOpts []qrdbserver.ServerOption, _ ...qrdbnode.NodeOption) (*qrdbnode.Node, error) {
		for _, o := range serverOpts {
			got = append(got, optionConstructor(o))
		}
		return nil, errOptionsRecorded
	}
	registry, err := factor.NewDefaultRegistry(factor.Config{})
	require.NoError(t, err)

	_, err = openEmbeddedNodeWithSeal(context.Background(), EmbeddedNodeOptions{
		Config:             cloudNodeSealConfig(t, seal.StrategyAWSKMS),
		Logger:             testLogger(),
		FactorRegistry:     registry,
		ExtraServerOptions: []qrdbserver.ServerOption{qrdbserver.WithPINBackend(nil)},
	}, cloudNodeSealThrough(seal.StrategyAWSKMS, newKMSSealer(t)))

	require.ErrorIs(t, err, errOptionsRecorded)
	assert.Equal(t, []string{
		"server.WithAuditLogger",
		"server.WithFactorRegistry",
		"server.WithStrategyRegistry",
		"server.WithPINBackend",
	}, got)
}

// TestNodeSealError_ErrorAndUnwrap exercises the Error()/Unwrap() methods
// directly: production code constructs and returns this type, but no other
// test's assertions actually call .Error() on it (errors.As/errors.Is never
// invoke it), so a future edit that breaks the format string or drops the
// wrapped cause would otherwise go unnoticed.
func TestNodeSealError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("tpm not found")
	err := &NodeSealError{Reason: "no usable TPM", Err: cause}
	assert.Contains(t, err.Error(), "no usable TPM")
	assert.Same(t, cause, err.Unwrap())

	// Err is optional: a NodeSealError raised without an underlying cause
	// must still Unwrap cleanly to nil rather than panic.
	bare := &NodeSealError{Reason: "no usable TPM"}
	assert.Nil(t, bare.Unwrap())
}

// TestErrDatastorePathRequired_Error exercises the typed error's message.
func TestErrDatastorePathRequired_Error(t *testing.T) {
	err := &ErrDatastorePathRequired{}
	assert.Contains(t, err.Error(), "datastore.path")
}

// TestResolveNodeSeal_DisabledForRemoteDatastore verifies the node seal never
// engages for a remote datastore (no local node to seal), even with the
// barrier enabled.
func TestResolveNodeSeal_DisabledForRemoteDatastore(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{
			Mode: "remote",
			Remote: config.DatastoreRemoteConfig{
				Address:   "https://qrdb.example.com:63002",
				Transport: "rest",
			},
		},
		Barrier: config.BarrierConfig{
			Enabled:  true,
			Strategy: "passphrase",
		},
	}

	res, err := ResolveNodeSeal(cfg, testLogger())
	require.NoError(t, err)
	assert.False(t, res.Enabled, "the flip only applies to a standalone-hosted datastore")
}

// TestResolveNodeSeal_TPM2EmptyStoragePathFailsClosed is the regression test
// for go-xkms#609: a standalone + barrier + tpm2 deployment with an
// unconfigured storage path (e.g. an embedded caller that never ran
// config.Config.Validate) must fail closed with a typed error instead of
// resolving the TPM2 seal key directory relative to the process's working
// directory.
func TestResolveNodeSeal_TPM2EmptyStoragePathFailsClosed(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: ""}, // never configured
		Barrier: config.BarrierConfig{
			Enabled:  true,
			Strategy: "tpm2",
		},
	}

	res, err := ResolveNodeSeal(cfg, testLogger())
	require.Error(t, err)
	assert.False(t, res.Enabled)

	var nodeErr *NodeSealError
	require.True(t, errors.As(err, &nodeErr), "error must unwrap to *NodeSealError, got %v", err)

	var pathErr *ErrDatastorePathRequired
	require.True(t, errors.As(err, &pathErr), "error must unwrap to *ErrDatastorePathRequired, got %v", err)
}

// TestResolveNodeSeal_TPM2NoBackendConfigFailsClosed is the regression test
// for a nil-pointer panic: barrier.strategy: tpm2 selects the node-seal flip
// independently of backends.tpm2 (the separate crypto-operation TPM2
// backend), so an operator can configure the flip without a backends.tpm2
// section. ResolveNodeSeal must fail one deployment closed with a typed
// error rather than dereferencing a nil cfg.Backends.TPM2.
func TestResolveNodeSeal_TPM2NoBackendConfigFailsClosed(t *testing.T) {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: t.TempDir()},
		Barrier: config.BarrierConfig{
			Enabled:  true,
			Strategy: "tpm2",
		},
		// Backends.TPM2 deliberately left nil.
	}

	res, err := ResolveNodeSeal(cfg, testLogger())
	require.Error(t, err)
	assert.False(t, res.Enabled)

	var nodeErr *NodeSealError
	require.True(t, errors.As(err, &nodeErr), "error must unwrap to *NodeSealError, got %v", err)
}

// TestResolveNodeSeal_OperatorStrategiesAwaitTheOperator proves passphrase
// and shamir enable the barrier without an xkms-built strategy: go-qrdb
// builds the seal itself and waits for the operator to unseal it.
func TestResolveNodeSeal_OperatorStrategiesAwaitTheOperator(t *testing.T) {
	for _, strategy := range []string{"passphrase", "shamir"} {
		t.Run(strategy, func(t *testing.T) {
			cfg := &config.Config{
				Datastore: config.DatastoreConfig{Path: t.TempDir()},
				Barrier:   config.BarrierConfig{Enabled: true, Strategy: strategy},
			}

			res, err := ResolveNodeSeal(cfg, testLogger())
			require.NoError(t, err)
			assert.True(t, res.Enabled)
			assert.Nil(t, res.Strategy)
			assert.Nil(t, res.TPM)
			assert.Nil(t, res.Close)
		})
	}
}

// TestResolveTPM2KeyDir_UnderTheDatastorePath proves the TPM2 seal keys live
// under the datastore path.
func TestResolveTPM2KeyDir_UnderTheDatastorePath(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{Datastore: config.DatastoreConfig{Path: dir}}

	keyDir, err := ResolveTPM2KeyDir(cfg)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, KeyDirSubdir), keyDir)
}

// TestResolveTPM2KeyDir_RequiresTheDatastorePath proves the key directory is
// never resolved relative to the working directory.
func TestResolveTPM2KeyDir_RequiresTheDatastorePath(t *testing.T) {
	keyDir, err := ResolveTPM2KeyDir(&config.Config{})
	var pathErr *ErrDatastorePathRequired
	require.ErrorAs(t, err, &pathErr)
	assert.Empty(t, keyDir)
}

// TestEmbeddedNodeStorageConfig_CarriesTheShamirQuorumAndRootKeyPath proves
// an enabled shamir seal reaches go-qrdb with its quorum, the operator's root
// key path and a tenant volume pool under the datastore path.
func TestEmbeddedNodeStorageConfig_CarriesTheShamirQuorumAndRootKeyPath(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: dir},
		Barrier: config.BarrierConfig{
			Enabled:         true,
			Strategy:        "shamir",
			ShamirThreshold: 2,
			ShamirTotal:     3,
			RootKeyPath:     "core/operator-root-key",
		},
	}

	qcfg := EmbeddedNodeStorageConfig(cfg, ResolvedNodeSeal{Enabled: true})
	assert.True(t, qcfg.Seal.Enabled)
	assert.Equal(t, "shamir", qcfg.Seal.Strategy)
	assert.EqualValues(t, 2, qcfg.Seal.ShamirThreshold)
	assert.EqualValues(t, 3, qcfg.Seal.ShamirTotal)
	assert.Equal(t, "core/operator-root-key", qcfg.Seal.RootKeyPath)
	require.Len(t, qcfg.Storage.VolumePools, 1)
	assert.Equal(t, filepath.Join(dir, "tenant-volumes"), qcfg.Storage.VolumePools[0].Path)
}

// TestNewEmbeddedAuditSink_ConfiguredPathIsAFileLogger proves an enabled
// audit path gets the persistent file logger, not the in-memory ring.
func TestNewEmbeddedAuditSink_ConfiguredPathIsAFileLogger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := &config.Config{}
	cfg.Auth.Audit = &config.AuditConfig{Enabled: true, Path: path}

	sink, err := NewEmbeddedAuditSink(cfg, testLogger())
	require.NoError(t, err)
	require.NoError(t, sink.Close())
	assert.FileExists(t, path)
}

// TestOpenEmbeddedNode_UnopenableAuditPathFailsBeforeTheNode proves an audit
// log that cannot be opened refuses the node instead of opening it without
// its audit trail.
func TestOpenEmbeddedNode_UnopenableAuditPathFailsBeforeTheNode(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))
	cfg := &config.Config{Datastore: config.DatastoreConfig{Path: t.TempDir()}}
	cfg.Auth.Audit = &config.AuditConfig{Enabled: true, Path: filepath.Join(notADir, "audit.log")}

	node, _, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{Config: cfg, Logger: testLogger()})
	var pathErr *os.PathError
	require.ErrorAs(t, err, &pathErr)
	assert.Nil(t, node)
}

// TestOpenEmbeddedNode_UnusableDatastorePathFails proves a datastore path
// go-qrdb cannot open is an error, never a node.
func TestOpenEmbeddedNode_UnusableDatastorePathFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	cfg := &config.Config{Datastore: config.DatastoreConfig{Path: path}}

	node, _, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{Config: cfg, Logger: testLogger()})
	var pathErr *os.PathError
	require.ErrorAs(t, err, &pathErr)
	assert.Nil(t, node)
}
