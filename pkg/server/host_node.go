package server

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"

	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
)

// ErrHostNodeConfigMissing is returned by StartHostNode when it is given no
// configuration.
var ErrHostNodeConfigMissing = errors.New("host node: configuration is required")

// HostModuleError refuses a host's module list before anything is started:
// go-qrdb panics on a duplicate name, and a nil module has none.
type HostModuleError struct {
	// Index is the module's position among all the host's modules:
	// HostNodeConfig.Modules first, then each WithExtraModules option's in
	// the order the options are applied.
	Index int
	// Name is the module's name; empty for a nil module.
	Name string
	// Reason says what is wrong with it.
	Reason string
}

// Error implements error.
func (e *HostModuleError) Error() string {
	return fmt.Sprintf("host node: module %d (%q): %s", e.Index, e.Name, e.Reason)
}

// checkHostModules refuses a nil module (a nil pointer included), one without
// a name, and a name taken by the xkms module or by an earlier host module.
// New runs it on the server's full list once every option is applied.
func checkHostModules(mods []qrdbserver.ServiceModule) error {
	taken := map[string]struct{}{apimodule.ModuleName: {}}
	for i, m := range mods {
		if v := reflect.ValueOf(m); !v.IsValid() || (v.Kind() == reflect.Pointer && v.IsNil()) {
			return &HostModuleError{Index: i, Reason: "module is nil"}
		}
		name := m.Name()
		if name == "" {
			return &HostModuleError{Index: i, Reason: "module has no name"}
		}
		if _, dup := taken[name]; dup {
			return &HostModuleError{Index: i, Name: name, Reason: "name is already mounted"}
		}
		taken[name] = struct{}{}
	}
	return nil
}

// HostNodeConfig is what a host hands StartHostNode (row host-node): its
// configuration, the modules it mounts beside the xkms module on the node's
// unified server, its audit logger, the context that bounds boot, and any
// further server options.
type HostNodeConfig struct {
	// Config is the host's go-xkms configuration. Required.
	Config *config.Config
	// Modules are mounted on the node's unified server beside the xkms
	// module (WithExtraModules).
	Modules []qrdbserver.ServiceModule
	// AuditLogger is the host's audit logger: the node's audit sink, the
	// CA's and every service's (WithAuditLogger). The host owns it, and the
	// server never closes it. After a successful start the host closes it
	// once Server.Shutdown has returned. When StartHostNode returns an
	// error, the node is closed and nothing writes to the logger any more,
	// so the host may close it at once, with one exception: an error
	// BootCompletionFailure matches still owns the open node, and the host
	// closes the logger after ServeBootFailure or QRDBNodeError.Close has
	// returned. Nil opens the sink the configuration names, which the
	// server owns.
	AuditLogger qrdbsdk.NodeAuditLogger
	// BootContext bounds the boot (WithBootContext). Nil leaves the
	// server's default.
	BootContext context.Context
	// Options are applied after the fields above.
	Options []Option
}

// HostNode is what StartHostNode returns: the composed server and the parts
// of it a host works with. Node and the module are nil when the datastore is
// remote (no node is hosted in-process).
type HostNode struct {
	// Server is the composed go-xkms server; the host starts and shuts it
	// down (Start, Shutdown).
	Server *Server
	// Node is the go-qrdb node with go-xkms at every seam.
	Node *qrdbnode.Node
	// Client is the node's in-process client.
	Client *qrdbsdk.Client
	// Datastore is go-xkms's datastore on the node.
	Datastore *datastore.Datastore
	// CA is the TrustedCA, built on the node's datastore.
	CA ca.TrustedCA
	// Module is the xkms module mounted on the node's unified server.
	Module *apimodule.Module
}

// StartHostNode is the one start path of a go-qrdb node with go-xkms at
// every seam (row host-node, plans/3547.md): node configuration and build,
// seal resolution, the sealed window and unseal, the serving certificates,
// inter-node mTLS, the cluster CA key, key-wrap, key delivery, the peer
// attestation gate, the audit sink, the leader wait, the CA and first boot.
// xkmsd starts through it.
func StartHostNode(hc HostNodeConfig) (*HostNode, error) {
	if hc.Config == nil {
		return nil, ErrHostNodeConfigMissing
	}
	opts := make([]Option, 0, len(hc.Options)+3)
	if len(hc.Modules) > 0 {
		opts = append(opts, WithExtraModules(hc.Modules...))
	}
	if hc.AuditLogger != nil {
		opts = append(opts, WithAuditLogger(hc.AuditLogger))
	}
	if hc.BootContext != nil {
		opts = append(opts, WithBootContext(hc.BootContext))
	}
	opts = append(opts, hc.Options...)

	s, err := New(hc.Config, opts...)
	if err != nil {
		return nil, err
	}
	return &HostNode{
		Server:    s,
		Node:      s.qrdbNode,
		Client:    s.QRDBClient(),
		Datastore: s.Datastore(),
		CA:        s.CA(),
		Module:    s.xkmsModule,
	}, nil
}
