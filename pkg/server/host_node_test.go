package server

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"testing"

	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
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
