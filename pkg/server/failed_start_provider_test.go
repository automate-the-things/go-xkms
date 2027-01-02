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

package server

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"

	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const (
	closedNode     = "node"
	closedProvider = "provider"
)

// closeOrder records what a failed start or a shutdown closed, in order.
type closeOrder struct {
	mu     sync.Mutex
	events []string
}

func (o *closeOrder) add(event string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, event)
}

func (o *closeOrder) list() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string{}, o.events...)
}

// orderedProvider is a PKCS#11 provider that records each Close.
type orderedProvider struct {
	types.KeyProvider
	order *closeOrder
	err   error
}

func (p *orderedProvider) Close() error {
	p.order.add(closedProvider)
	return p.err
}

// withPreNodeProvider registers a provider where openPreNodePKCS11Backend
// does, before the node is built, and records the node's close:
// stopQRDBNode runs nodeSealClose once the node has closed.
func withPreNodeProvider(order *closeOrder, closeErr error) Option {
	return func(s *Server) {
		s.nodeOptionsObserver = func([]qrdbserver.ServerOption, []qrdbnode.NodeOption) {
			s.keyProviders["pkcs11"] = &orderedProvider{order: order, err: closeErr}
			sealClose := s.nodeSealClose
			s.nodeSealClose = func() error {
				order.add(closedNode)
				if sealClose == nil {
					return nil
				}
				return sealClose()
			}
		}
	}
}

// atSealedWindow runs fn as the server is about to open the sealed window.
func atSealedWindow(fn func(s *Server)) Option {
	return func(s *Server) {
		s.logger = slog.New(&walRebootSignalHandler{
			Handler: slog.Default().Handler(),
			match:   "opening the sealed-window listener",
			signal:  func() { fn(s) },
			once:    &sync.Once{},
		})
	}
}

// passphraseFirstBoot initialises the barrier of the node New builds from cfg
// and returns that node, open and unsealed.
func passphraseFirstBoot(t *testing.T, cfg *config.Config) *qrdbnode.Node {
	t.Helper()
	sealed := embeddednode.ResolvedNodeSeal{Enabled: true}
	nodeOpts, serverOpts, err := embeddednode.NodeSealOptions(sealed)
	require.NoError(t, err)
	node, err := qrdbnode.NewStandaloneNode(t.Context(), embeddednode.EmbeddedNodeStorageConfig(cfg, sealed), serverOpts,
		append(nodeOpts, qrdbnode.WithLogger(slog.Default()),
			qrdbnode.WithSealPassphrase([]byte(walRebootPassphrase)), serviceprincipal.Option())...)
	require.NoError(t, err)
	require.False(t, node.IsSealed(), "first boot must unseal")
	return node
}

// TestNew_FailedStartClosesThePreNodeProvider covers each way New returns no
// server once the node is up and before closeBackends takes over: the PKCS#11
// provider opened before the node closes once, after the node.
func TestNew_FailedStartClosesThePreNodeProvider(t *testing.T) {
	passphrase := config.BarrierConfig{Enabled: true, Strategy: "passphrase"}

	t.Run("failed start", func(t *testing.T) {
		xkms.Reset()
		t.Cleanup(xkms.Reset)
		cfg := qrdbBarrierConfig(t)
		cfg.Barrier = passphrase
		cfg.Barrier.SealedWindowTimeout = "100ms"

		order := &closeOrder{}
		providerErr := errors.New("provider close failed")
		srv, err := newServerWithCleanup(t, cfg, withPreNodeProvider(order, providerErr))
		assert.Nil(t, srv)
		var canceled *qrdbserver.SealedWindowCanceledError
		require.ErrorAs(t, err, &canceled)
		require.ErrorIs(t, err, providerErr, "the close error is reported beside the cause")
		assert.Equal(t, []string{closedNode, closedProvider}, order.list())
	})

	t.Run("cancelled start", func(t *testing.T) {
		xkms.Reset()
		t.Cleanup(xkms.Reset)
		cfg := qrdbBarrierConfig(t)
		cfg.Barrier = passphrase
		bootCtx, cancel := context.WithCancel(t.Context())
		defer cancel()

		order := &closeOrder{}
		srv, err := newServerWithCleanup(t, cfg, WithBootContext(bootCtx),
			withPreNodeProvider(order, nil), atSealedWindow(func(*Server) { cancel() }))
		assert.Nil(t, srv)
		require.ErrorIs(t, err, ErrBootCancelled)
		assert.Equal(t, []string{closedNode, closedProvider}, order.list())
	})

	t.Run("later step", func(t *testing.T) {
		xkms.Reset()
		t.Cleanup(xkms.Reset)
		cfg := qrdbBarrierConfig(t)
		// An inline secret is refused after the storage is up.
		cfg.Backends.PKCS11 = &config.PKCS11Config{Pin: &types.SecretValue{Raw: "1234"}}

		order := &closeOrder{}
		srv, err := newServerWithCleanup(t, cfg, withPreNodeProvider(order, nil))
		assert.Nil(t, srv)
		var svcErr *ErrServiceInit
		require.ErrorAs(t, err, &svcErr)
		assert.Equal(t, "config secret resolution", svcErr.Service)
		assert.Equal(t, []string{closedNode, closedProvider}, order.list())
	})

	// The failed-boot listener keeps the node, so the provider stays open with
	// it and closes when the listener's owner closes the node.
	t.Run("boot completion failure", func(t *testing.T) {
		xkms.Reset()
		t.Cleanup(xkms.Reset)
		cfg := qrdbBarrierConfig(t)
		cfg.Barrier = passphrase
		node := passphraseFirstBoot(t, cfg)
		walRebootPut(t, node, 0, walRebootRecords)
		require.NoError(t, node.Close())
		walRebootCorruptInteriorWALBlock(t, cfg.Datastore.Path)

		order := &closeOrder{}
		// A failed unseal leaves the window waiting, so it ends the start.
		bootCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var unsealErr error
		srv, err := newServerWithCleanup(t, cfg, WithBootContext(bootCtx), withPreNodeProvider(order, nil),
			atSealedWindow(func(s *Server) {
				unsealErr = s.qrdbNode.Services().Barrier.BarrierUnseal(context.Background(), []byte(walRebootPassphrase))
				if unsealErr != nil {
					cancel()
				}
			}))
		require.NoError(t, unsealErr)
		assert.Nil(t, srv)
		nodeErr, ok := BootCompletionFailure(err)
		require.True(t, ok, "got %v", err)
		assert.Empty(t, order.list(), "the listener still has the node")

		require.NoError(t, nodeErr.Close())
		require.NoError(t, nodeErr.Close())
		assert.Equal(t, []string{closedNode, closedProvider}, order.list())
	})
}

// TestNew_LateFailureClosesThePreNodeProviderOnce covers a step that ends in
// closeBackends: the PKCS#11 provider closes once, after the node.
func TestNew_LateFailureClosesThePreNodeProviderOnce(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	cfg := qrdbBarrierConfig(t)
	cfg.Invite = &config.InviteConfig{DefaultTTL: "not-a-duration"}

	order := &closeOrder{}
	srv, err := newServerWithCleanup(t, cfg, withPreNodeProvider(order, nil))
	assert.Nil(t, srv)
	var parseErr *InviteConfigParseError
	require.ErrorAs(t, err, &parseErr)
	assert.Equal(t, []string{closedNode, closedProvider}, order.list())
}

// TestShutdown_ClosesThePreNodeProviderOnceAfterTheNode covers a normal
// shutdown, where a keystore over the PKCS#11 provider is closed as well.
func TestShutdown_ClosesThePreNodeProviderOnceAfterTheNode(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	order := &closeOrder{}
	srv, err := newServerWithCleanup(t, qrdbBarrierConfig(t), withPreNodeProvider(order, nil))
	require.NoError(t, err)
	require.Contains(t, srv.backends, string(xkms.BackendPKCS11), "a keystore is over the provider")
	assert.Empty(t, order.list(), "nothing closes while the server runs")

	require.NoError(t, srv.Shutdown())
	assert.Equal(t, []string{closedNode, closedProvider}, order.list())
}
