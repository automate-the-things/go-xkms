package server

import (
	"context"
	"errors"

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

// HostNodeConfig is what a host hands StartHostNode (row host-node): its
// configuration, the modules it mounts beside the xkms module on the node's
// unified server, the context that bounds boot, and any further server
// options.
type HostNodeConfig struct {
	// Config is the host's go-xkms configuration. Required.
	Config *config.Config
	// Modules are mounted on the node's unified server beside the xkms
	// module (WithExtraModules).
	Modules []qrdbserver.ServiceModule
	// BootContext bounds the boot (WithBootContext). Nil leaves the
	// server's default.
	BootContext context.Context
	// Options are applied after Modules and BootContext.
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
	opts := make([]Option, 0, len(hc.Options)+2)
	if len(hc.Modules) > 0 {
		opts = append(opts, WithExtraModules(hc.Modules...))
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
