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

// Package hostnode starts a go-qrdb node with go-xkms's implementation at
// every seam, for a host that embeds go-xkms. Start is the same start path
// xkmsd uses (row host-node, docs/plans/3547.md).
//
// It is a package of its own, not part of the root SDK package: the server
// Start composes imports the root package, so an export there would be an
// import cycle.
package hostnode

import (
	"context"
	"log/slog"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/server"
)

// Settings is go-xkms's configuration, the one xkmsd reads from its file.
type Settings = config.Config

// SoftwareBackendSettings configures Settings.Backends.Software.
type SoftwareBackendSettings = config.SoftwareConfig

// Config is what a host hands Start: its settings, the modules it mounts
// beside the xkms module, its audit logger, the context that bounds boot and
// any further options.
type Config = server.HostNodeConfig

// Node is a started host node: the server the host starts and shuts down, the
// go-qrdb node and its client, the datastore, the CA and the xkms module.
type Node = server.HostNode

// Option is a further server option, for Config.Options.
type Option = server.Option

// ModuleError refuses a host's module list before anything is started. Match
// it with errors.As on a *ModuleError.
type ModuleError = server.HostModuleError

// BootError is a node that failed to open or to complete its boot. When
// BootCompletionFailure returns one, the caller owns its open node.
type BootError = server.QRDBNodeError

// ErrConfigMissing is returned by Start when Config.Config is nil.
var ErrConfigMissing = server.ErrHostNodeConfigMissing

// Start builds the node cfg describes and returns it with go-xkms at every
// seam. The caller then runs Node.Server.Start and, at the end,
// Node.Server.Shutdown.
func Start(cfg Config) (*Node, error) {
	return server.StartHostNode(cfg)
}

// BootCompletionFailure reports whether err is a boot that failed after the
// node opened, and returns the error that owns that node. The caller passes it
// to ServeBootFailure or calls its Close.
func BootCompletionFailure(err error) (*BootError, bool) {
	return server.BootCompletionFailure(err)
}

// ServeBootFailure serves the failed boot's health answer on the node bootErr
// owns until ctx ends, then closes the node.
func ServeBootFailure(ctx context.Context, settings *Settings, bootErr *BootError, logger *slog.Logger) error {
	return server.ServeBootFailure(ctx, settings, bootErr, logger)
}
