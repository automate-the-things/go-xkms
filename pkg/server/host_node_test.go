package server

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// optionConstructor names the go-qrdb constructor a functional option came
// from: "server.WithAuditLogger" for the closure WithAuditLogger returns.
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
	for len(parts) > 2 && strings.HasPrefix(parts[len(parts)-1], "func") || len(parts) > 2 && isDigits(parts[len(parts)-1]) {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, ".")
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func TestStartHostNode_RefusesMissingConfig(t *testing.T) {
	hn, err := StartHostNode(HostNodeConfig{})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrHostNodeConfigMissing), "got %v", err)
	assert.Nil(t, hn)
}

func TestStartHostNode_RefusesBadModules(t *testing.T) {
	type modules = []qrdbserver.ServiceModule
	named := func(name string) qrdbserver.ServiceModule { return &fakeServiceModule{name: name} }
	tests := []struct {
		name string
		// mods go through HostNodeConfig.Modules, each opts entry through
		// its own WithExtraModules in HostNodeConfig.Options.
		mods modules
		opts []modules
		want HostModuleError
	}{
		{"nil", modules{named("a"), nil}, nil,
			HostModuleError{Index: 1, Reason: "module is nil"}},
		{"nil pointer", modules{(*fakeServiceModule)(nil)}, nil,
			HostModuleError{Index: 0, Reason: "module is nil"}},
		{"unnamed", modules{named("")}, nil,
			HostModuleError{Index: 0, Reason: "module has no name"}},
		{"duplicate", modules{named("a"), named("a")}, nil,
			HostModuleError{Index: 1, Name: "a", Reason: "name is already mounted"}},
		{"the xkms module's name", modules{named(apimodule.ModuleName)}, nil,
			HostModuleError{Index: 0, Name: apimodule.ModuleName, Reason: "name is already mounted"}},
		{"nil through Options", nil, []modules{{named("a"), nil}},
			HostModuleError{Index: 1, Reason: "module is nil"}},
		{"nil pointer through Options", nil, []modules{{(*fakeServiceModule)(nil)}},
			HostModuleError{Index: 0, Reason: "module is nil"}},
		{"unnamed through Options", nil, []modules{{named("")}},
			HostModuleError{Index: 0, Reason: "module has no name"}},
		{"duplicate through Options", nil, []modules{{named("a"), named("a")}},
			HostModuleError{Index: 1, Name: "a", Reason: "name is already mounted"}},
		{"duplicate across two Options", nil, []modules{{named("a")}, {named("a")}},
			HostModuleError{Index: 1, Name: "a", Reason: "name is already mounted"}},
		{"duplicate between Modules and Options", modules{named("a"), named("b")}, []modules{{named("a")}},
			HostModuleError{Index: 2, Name: "a", Reason: "name is already mounted"}},
		{"the xkms module's name through Options", nil, []modules{{named(apimodule.ModuleName)}},
			HostModuleError{Index: 0, Name: apimodule.ModuleName, Reason: "name is already mounted"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nodeBuilt := false
			opts := []Option{func(s *Server) {
				s.nodeOptionsObserver = func([]qrdbserver.ServerOption, []qrdbnode.NodeOption) { nodeBuilt = true }
			}}
			for _, mods := range tt.opts {
				opts = append(opts, WithExtraModules(mods...))
			}
			hn, err := StartHostNode(HostNodeConfig{Config: qrdbBarrierConfig(t), Modules: tt.mods, Options: opts})
			var modErr *HostModuleError
			require.ErrorAs(t, err, &modErr)
			assert.Equal(t, tt.want, *modErr)
			assert.Contains(t, err.Error(), tt.want.Reason)
			assert.Nil(t, hn)
			assert.False(t, nodeBuilt, "refused before the node is built")
		})
	}
}

// closeCountingLogger is a host's audit logger that counts its closes.
type closeCountingLogger struct {
	audittest.Recorder
	closes atomic.Int32
}

func (l *closeCountingLogger) Close() error {
	l.closes.Add(1)
	return nil
}

// TestStartHostNode_HostAuditLogger proves the host's logger is the node's
// and the services' one sink, and that Shutdown leaves it open.
func TestStartHostNode_HostAuditLogger(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	bootCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	host := &closeCountingLogger{}
	hn, err := StartHostNode(HostNodeConfig{Config: cfg, AuditLogger: host, BootContext: bootCtx})
	require.NoError(t, err)
	assert.Same(t, host, hn.Server.qrdbAuditSink, "the node's sink")
	assert.Same(t, host, hn.Server.auditLogger, "the services' sink")
	assert.NotEmpty(t, host.Records(), "boot is audited to the host's logger")

	require.NoError(t, hn.Server.Shutdown())
	assert.Zero(t, host.closes.Load(), "the host closes its own logger")
}

// TestStartHostNode_FailedStartLeavesHostLoggerIdle proves what
// HostNodeConfig.AuditLogger promises for a failed start: work the start
// began has ended when StartHostNode returns, so nothing writes to the host's
// logger afterwards, and the logger is left for the host to close.
func TestStartHostNode_FailedStartLeavesHostLoggerIdle(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	// Refused by one of the last steps of New, with the node up.
	cfg.Invite = &config.InviteConfig{DefaultTTL: "not-a-duration"}

	host := &closeCountingLogger{}
	finished := make(chan struct{})
	// The certificate issuance that waits for an offline CA is in flight
	// when the start fails, and audits as it ends.
	issuing := func(s *Server) {
		started := make(chan struct{})
		s.caAwaitRetryInterval = time.Millisecond
		s.ensureTLSCertFn = func(tlsBootstrapCA, types.StoreType) error {
			close(started)
			<-s.ctx.Done()
			time.Sleep(200 * time.Millisecond)
			defer close(finished)
			return host.Emit(context.Background(), qrdbsdk.NodeAuditEvent{})
		}
		s.upgradeTLSCertFn = func(caBundleSource) error { return nil }
		s.awaitIssuedTLSServerCert(nil, "")
		<-started
	}

	hn, err := StartHostNode(HostNodeConfig{Config: cfg, AuditLogger: host, Options: []Option{issuing}})
	atReturn := len(host.Records())
	var parseErr *InviteConfigParseError
	require.ErrorAs(t, err, &parseErr)
	assert.Nil(t, hn)

	<-finished
	assert.Len(t, host.Records(), atReturn, "no write after StartHostNode returned")
	assert.Zero(t, host.closes.Load(), "the host closes its own logger")
}

// TestInitializeAuditLogger_HostLoggerWithoutNode covers a server that hosts
// no node: the host's logger is used and stays the host's.
func TestInitializeAuditLogger_HostLoggerWithoutNode(t *testing.T) {
	host := &closeCountingLogger{}
	s := &Server{config: &config.Config{}, logger: slog.New(slog.DiscardHandler)}
	WithAuditLogger(host)(s)
	require.NoError(t, s.initializeAuditLogger())
	assert.Same(t, host, s.auditLogger)
	assert.Nil(t, s.ownedAuditLogger, "Shutdown closes only an owned logger")
}

// hostNodeServerOptionFloor and hostNodeNodeOptionFloor are the go-qrdb
// options xkmsd passed to its node before row host-node (#3547) gathered the
// bring-up behind StartHostNode, for a sealed standalone node with one host
// module: the plan's test that the one start path never passes fewer.
var (
	hostNodeServerOptionFloor = []string{
		"server.WithAuditLogger",
		"server.WithBootstrapCABundle",
		"server.WithFactorRegistry",
		"server.WithKeyWrapProvider",
		"server.WithModule", // the xkms module
		"server.WithModule", // the host's module
		"server.WithTLS",
	}
	hostNodeNodeOptionFloor = []string{
		"node.WithAuthenticators",
		"node.WithCertKeyProviderFactory",
		"node.WithClusterCAKeyProvider",
		"node.WithDefaultTenantEntitlements",
		"node.WithHeadSignerProvider",
		"node.WithLogger",
		"node.WithTenantIsolation",
	}
)

// missingFromFloor lists each name of floor that got holds fewer times.
func missingFromFloor(floor, got []string) []string {
	have := map[string]int{}
	for _, n := range got {
		have[n]++
	}
	var missing []string
	for _, n := range floor {
		if have[n] == 0 {
			missing = append(missing, n)
			continue
		}
		have[n]--
	}
	return missing
}

func TestMissingFromFloor_CountsRepeats(t *testing.T) {
	assert.Empty(t, missingFromFloor([]string{"a", "a", "b"}, []string{"b", "a", "a", "c"}))
	assert.Equal(t, []string{"a"}, missingFromFloor([]string{"a", "a", "b"}, []string{"a", "b"}))
	assert.Equal(t, []string{"a", "b"}, missingFromFloor([]string{"a", "b"}, nil))
}

// observeNodeOptions names the go-qrdb server and node options the bring-up
// hands to newQRDBNode. What pkg/embeddednode adds after that is checked at
// go-qrdb's constructors by its own tests.
func observeNodeOptions(serverNames, nodeNames *[]string) Option {
	return func(s *Server) {
		s.nodeOptionsObserver = func(so []qrdbserver.ServerOption, no []qrdbnode.NodeOption) {
			for _, o := range so {
				*serverNames = append(*serverNames, optionConstructor(o))
			}
			for _, o := range no {
				*nodeNames = append(*nodeNames, optionConstructor(o))
			}
		}
	}
}

// TestStartHostNode_PassesEveryNodeOption starts a sealed standalone node
// with a host module through StartHostNode and checks that every go-qrdb
// option xkmsd passed before the bring-up moved is still passed, and that
// the node, client, datastore, CA and xkms module it returns are the
// server's.
func TestStartHostNode_PassesEveryNodeOption(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	var serverNames, nodeNames []string
	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	bootCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hn, err := StartHostNode(HostNodeConfig{
		Config:      cfg,
		Modules:     []qrdbserver.ServiceModule{&fakeServiceModule{name: "host"}},
		BootContext: bootCtx,
		Options:     []Option{observeNodeOptions(&serverNames, &nodeNames)},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, hn.Server.Shutdown()) }()

	assert.Empty(t, missingFromFloor(hostNodeServerOptionFloor, serverNames),
		"go-qrdb server options no longer passed; got %q", serverNames)
	assert.Empty(t, missingFromFloor(hostNodeNodeOptionFloor, nodeNames),
		"go-qrdb node options no longer passed; got %q", nodeNames)

	assert.Equal(t, bootCtx, hn.Server.bootCtx, "BootContext bounds the boot")
	require.NotNil(t, hn.Node)
	assert.Same(t, hn.Server.qrdbNode, hn.Node)
	assert.False(t, hn.Node.IsSealed(), "strategy none auto-unseals")
	require.NotNil(t, hn.Client)
	assert.Same(t, hn.Server.QRDBClient(), hn.Client)
	require.NotNil(t, hn.Datastore)
	assert.Same(t, hn.Server.Datastore(), hn.Datastore)
	require.NotNil(t, hn.CA)
	assert.Equal(t, hn.Server.CA(), hn.CA)
	require.NotNil(t, hn.Module)
	assert.Same(t, hn.Server.xkmsModule, hn.Module)
	require.Len(t, hn.Server.extraModules, 1)
	assert.Equal(t, "host", hn.Server.extraModules[0].Name())
}

// TestStartHostNode_PassesThePeerAttestationGate starts the same node with
// attestation.peer_gate enabled: the gate's option joins the floor.
func TestStartHostNode_PassesThePeerAttestationGate(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	var serverNames, nodeNames []string
	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	cfg.Attestation = &config.AttestationConfig{PeerGate: "optional"}
	bootCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hn, err := StartHostNode(HostNodeConfig{
		Config:      cfg,
		Modules:     []qrdbserver.ServiceModule{&fakeServiceModule{name: "host"}},
		BootContext: bootCtx,
		Options: []Option{
			WithAttestedCallerPolicy(testAttestedCallerPolicy()),
			observeNodeOptions(&serverNames, &nodeNames),
		},
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, hn.Server.Shutdown()) }()

	assert.Empty(t, missingFromFloor(hostNodeServerOptionFloor, serverNames),
		"go-qrdb server options no longer passed; got %q", serverNames)
	assert.Empty(t, missingFromFloor(append([]string{"node.WithPeerAttestationGate"}, hostNodeNodeOptionFloor...), nodeNames),
		"go-qrdb node options no longer passed; got %q", nodeNames)
}

// startSecretsNode starts a host node with a barrier, which go-qrdb's
// credential store needs.
func startSecretsNode(t *testing.T) *HostNode {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	hn, err := StartHostNode(HostNodeConfig{Config: cfg})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, hn.Server.Shutdown()) })
	return hn
}

// secretsCaller returns a context of a service principal of tenantID that
// may store, read and describe secrets.
func secretsCaller(t *testing.T, tenantID string) context.Context {
	t.Helper()
	return qrdbsdk.WithIdentity(qrdbsdk.ContextWithTenant(context.Background(), tenantID),
		e2eServicePrincipal(t, "secrets-"+tenantID, tenantID, []string{
			string(qrdbsdk.PermissionCredentialsStore), string(qrdbsdk.PermissionCredentialsRetrieve),
			string(qrdbsdk.PermissionCredentialsListVersions),
		}))
}

func TestHostNodeSecrets_StoresInTheNodesStore(t *testing.T) {
	hn := startSecretsNode(t)
	secrets := hn.Secrets()
	require.NotNil(t, secrets)

	ctx := secretsCaller(t, qrdbsdk.SystemTenantID)
	require.NoError(t, secrets.CredentialStore(ctx, "db-password", []byte("s3cret")))

	// The node's own service, not the client under test, holds the record.
	stored, err := hn.Node.Services().Credential.CredentialRetrieveBuffer(ctx, "db-password")
	require.NoError(t, err)
	defer stored.Destroy()
	same, err := stored.EqualBytes([]byte("s3cret"))
	require.NoError(t, err)
	assert.True(t, same, "the node's store holds the stored value")

	state, err := secrets.CredentialDescribe(ctx, &xkmssdk.SecretsDescribeRequest{Name: "db-password"})
	require.NoError(t, err)
	assert.Equal(t, "db-password", state.Name, "the lifecycle verbs read the same store")

	err = secrets.CredentialStore(context.Background(), "db-password", []byte("other"))
	assert.ErrorIs(t, err, qrdbsdk.ErrUnauthenticated, "a call without an identity is refused")
}

func TestHostNodeSecrets_NilOnARemoteDatastore(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	s := startRemoteXKMS(t, startRemoteQRDB(t).cfg)
	hn := &HostNode{Server: s, Node: s.qrdbNode, Client: s.QRDBClient(), Datastore: s.Datastore(), Module: s.xkmsModule}
	require.NotNil(t, hn.Datastore.Client(), "the datastore reaches the remote node")
	assert.Nil(t, hn.Secrets())
}

func TestHostNodeSecrets_TenantFromTheCallersIdentity(t *testing.T) {
	hn := startSecretsNode(t)
	secrets := hn.Secrets()
	require.NotNil(t, secrets)
	createGateTenant(context.Background(), t, hn.Server, "tenant-a", true)
	createGateTenant(context.Background(), t, hn.Server, "tenant-b", true)
	createGateTenant(context.Background(), t, hn.Server, "tenant-shared", false)

	callerA, callerB := secretsCaller(t, "tenant-a"), secretsCaller(t, "tenant-b")
	require.NoError(t, secrets.CredentialStore(callerA, "db-password", []byte("of-a")))

	_, err := secrets.CredentialRetrieveBuffer(callerB, "db-password")
	var notFound *xkmssdk.SecretsKeyNotFoundError
	require.ErrorAs(t, err, &notFound, "tenant-b's store does not have tenant-a's secret")

	// tenant-b's identity cannot name tenant-a's store.
	_, err = secrets.CredentialRetrieveBuffer(qrdbsdk.ContextWithTenant(callerB, "tenant-a"), "db-password")
	var denied *qrdbsdk.PermissionDeniedError
	require.ErrorAs(t, err, &denied)

	value, err := secrets.CredentialRetrieveBuffer(callerA, "db-password")
	require.NoError(t, err)
	defer value.Destroy()
	same, err := value.EqualBytes([]byte("of-a"))
	require.NoError(t, err)
	assert.True(t, same, "tenant-a reads its own value back")

	// go-qrdb's own error comes through for a tenant without a barrier.
	err = secrets.CredentialStore(secretsCaller(t, "tenant-shared"), "db-password", []byte("x"))
	require.ErrorContains(t, err, `tenant "tenant-shared" has no dedicated barrier`)
}
