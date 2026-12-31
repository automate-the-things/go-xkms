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
	credentialspkg "github.com/jeremyhahn/go-xkms/pkg/server/credentials"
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
	return startSecretsNodeWith(t, config.CredentialsConfig{})
}

// startSecretsNodeWith is startSecretsNode with the given backend credential
// configuration.
func startSecretsNodeWith(t *testing.T, creds config.CredentialsConfig) *HostNode {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	cfg.Credentials = creds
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

// everySecretsPermission is a system-tenant caller with every credentials:*
// permission: what it is refused, the boundary refuses and not the authorizer.
func everySecretsPermission(t *testing.T) context.Context {
	t.Helper()
	return qrdbsdk.WithIdentity(qrdbsdk.ContextWithTenant(context.Background(), qrdbsdk.SystemTenantID),
		e2eServicePrincipal(t, "secrets-all", qrdbsdk.SystemTenantID, []string{
			string(qrdbsdk.PermissionCredentialsSubmit), string(qrdbsdk.PermissionCredentialsStrategy),
			string(qrdbsdk.PermissionCredentialsList), string(qrdbsdk.PermissionCredentialsDelete),
			string(qrdbsdk.PermissionCredentialsRotate), string(qrdbsdk.PermissionCredentialsGCExpired),
			string(qrdbsdk.PermissionCredentialsRetrieveVersion), string(qrdbsdk.PermissionCredentialsListVersions),
			string(qrdbsdk.PermissionCredentialsStore), string(qrdbsdk.PermissionCredentialsRetrieve),
		}))
}

// secretsCallNaming builds the arguments of a method of HostNode.Secrets()
// after its context, with name wherever the method takes one. named is false
// when it takes none.
func secretsCallNaming(t *testing.T, m reflect.Method, name string) (args []reflect.Value, named bool) {
	t.Helper()
	for i := 1; i < m.Type.NumIn(); i++ {
		in := m.Type.In(i)
		switch {
		case in.Kind() == reflect.String:
			args, named = append(args, reflect.ValueOf(name).Convert(in)), true
		case in == reflect.TypeFor[[]byte]():
			args = append(args, reflect.ValueOf([]byte("overwritten")))
		case in.Kind() == reflect.Pointer && in.Elem().Kind() == reflect.Struct:
			req := reflect.New(in.Elem())
			if field := req.Elem().FieldByName("Name"); field.IsValid() {
				field.SetString(name)
				named = true
			}
			args = append(args, req)
		default:
			t.Fatalf("%s takes a %s: teach this test to fill it", m.Name, in)
		}
	}
	return args, named
}

// TestHostNodeSecrets_RefusesTheServersRecords calls every method of the
// host's client with the names of the server's own records. It walks the
// methods by reflection, so one that go-qrdb adds is held to the boundary
// too.
func TestHostNodeSecrets_RefusesTheServersRecords(t *testing.T) {
	hn := startSecretsNodeWith(t, config.CredentialsConfig{SealStrategy: credentialspkg.StrategyBarrier})
	secrets := hn.Secrets()
	require.NotNil(t, secrets)
	ctx := everySecretsPermission(t)

	const pin = "pkcs11-user-pin"
	journal := backendPINCustodyJournal(pin)
	backend := hn.Server.CredentialService()
	require.NoError(t, backend.StoreCredential(context.Background(), pin, []byte("1234")))
	require.NoError(t, backend.StoreCredential(context.Background(), journal, []byte("sealed")))

	// The records rest in the store the host's client works on.
	records, err := hn.Node.Services().Credential.CredentialList(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"xkms-backend." + pin, journal}, records)

	// The methods that take no name; the lists have tests of their own.
	nameless := map[string]bool{"CredentialStrategy": true, "CredentialList": true, "CredentialMigrationConflicts": true}
	client := reflect.TypeOf((*HostNode).Secrets).Out(0)
	require.NotZero(t, client.NumMethod())
	for i := range client.NumMethod() {
		// A method of an interface type has no receiver among its inputs.
		m := client.Method(i)
		for _, name := range []string{"xkms-backend." + pin, journal, " xkms-backend." + pin} {
			args, named := secretsCallNaming(t, m, name)
			if !named {
				assert.True(t, nameless[m.Name], "%s takes no name: check what it answers and list it here", m.Name)
				continue
			}
			out := reflect.ValueOf(secrets).MethodByName(m.Name).Call(append([]reflect.Value{reflect.ValueOf(ctx)}, args...))
			err, _ := out[len(out)-1].Interface().(error)
			assert.ErrorIs(t, err, credentialspkg.ErrReservedCredentialName, "%s(%q)", m.Name, name)
		}
	}

	// The credential's bare name is a secret of the host's own, and a path
	// that would lead to the record is only a name.
	require.NoError(t, secrets.CredentialStore(ctx, pin, []byte("the host's")))
	_, err = secrets.CredentialRetrieveBuffer(ctx, "x/../xkms-backend."+pin)
	var notFound *xkmssdk.SecretsKeyNotFoundError
	assert.ErrorAs(t, err, &notFound)

	for name, want := range map[string]string{pin: "1234", journal: "sealed"} {
		value, err := backend.RetrieveCredentialBuffer(context.Background(), name)
		require.NoError(t, err, name)
		defer value.Destroy()
		same, err := value.EqualBytes([]byte(want))
		require.NoError(t, err)
		assert.True(t, same, "the server still reads its own %s unchanged", name)
	}

	list, err := secrets.CredentialList(ctx, &xkmssdk.SecretsListRequest{})
	require.NoError(t, err)
	assert.Equal(t, []string{pin}, list.Names, "the host's list holds the host's secret only")
}

// conflictingSecrets is a client whose store has migration conflicts.
type conflictingSecrets struct {
	xkmssdk.SecretsClient
	names []string
}

func (c conflictingSecrets) CredentialMigrationConflicts(context.Context) (*xkmssdk.SecretsMigrationConflictsResponse, error) {
	resp := &xkmssdk.SecretsMigrationConflictsResponse{}
	for _, name := range c.names {
		resp.Conflicts = append(resp.Conflicts, xkmssdk.SecretsMigrationConflict{Name: name, Value: true})
	}
	return resp, nil
}

func TestHostSecrets_MigrationConflictsLeaveOutTheServersRecords(t *testing.T) {
	h := hostSecrets{secrets: conflictingSecrets{names: []string{"db-password", "xkms-backend.pin", "xkms-internal.journal"}}}
	resp, err := h.CredentialMigrationConflicts(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []xkmssdk.SecretsMigrationConflict{{Name: "db-password", Value: true}}, resp.Conflicts)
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

	// An identity of tenant-a may do what its permissions say and no more:
	// this one writes to the store and does not read from it.
	writerA := qrdbsdk.WithIdentity(qrdbsdk.ContextWithTenant(context.Background(), "tenant-a"),
		e2eServicePrincipal(t, "secrets-writer", "tenant-a", []string{string(qrdbsdk.PermissionCredentialsStore)}))
	require.NoError(t, secrets.CredentialStore(writerA, "api-token", []byte("token")))
	denied = nil
	_, err = secrets.CredentialRetrieveBuffer(writerA, "api-token")
	require.ErrorAs(t, err, &denied, "the tenant matches, the retrieve permission is missing")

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
