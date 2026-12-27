package server

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestStopQRDBNode_ConcurrentWithNodeGoroutines starts the embedded QRDB
// node the way the CA start-up path does, then cancels the server context
// (as New does on a failed start) and stops the node while the node's own
// goroutines are still reacting to that cancellation. Under -race this must
// report no data race between stopQRDBNode and the node goroutines started
// by newQRDBNode.
func TestStopQRDBNode_ConcurrentWithNodeGoroutines(t *testing.T) {
	dataDir := t.TempDir()
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		s := &Server{
			ctx: ctx,
			config: &config.Config{
				Datastore: config.DatastoreConfig{Path: filepath.Join(dataDir, "storage")},
			},
			logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		require.NoError(t, s.initializeQRDBStorage())
		require.NotNil(t, s.qrdbNode, "the embedded node must be running before the stop")

		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			cancel()
		}()
		var stopErr error
		go func() {
			defer wg.Done()
			<-start
			stopErr = s.closeQRDBStorage()
		}()
		close(start)
		wg.Wait()
		require.NoError(t, stopErr)
		require.Nil(t, s.qrdbNode)
		require.Nil(t, s.qrdbClient)
		require.Nil(t, s.qrdbAuditSink)
	}
}

// countingAdvertiser counts how often the server stops it.
type countingAdvertiser struct{ stops atomic.Int32 }

func (a *countingAdvertiser) Stop() { a.stops.Add(1) }

// lockProbeAdvertiser counts its stops and those made while s.mu was held.
type lockProbeAdvertiser struct {
	countingAdvertiser
	s      *Server
	locked atomic.Int32
}

func (a *lockProbeAdvertiser) Stop() {
	a.countingAdvertiser.Stop()
	if !a.s.mu.TryLock() {
		a.locked.Add(1)
		return
	}
	a.s.mu.Unlock()
}

// TestStartHostNode_StopsTheAdvertiserWithTheOneNode follows a node from start
// to end on both ways down: Shutdown, and a boot that fails with the node up.
// Each stops the cluster TLS advertiser once without holding the server's
// lock, and neither builds a second node, which would run without an
// advertiser.
func TestStartHostNode_StopsTheAdvertiserWithTheOneNode(t *testing.T) {
	for name, badInvite := range map[string]bool{"shutdown": false, "failed boot": true} {
		t.Run(name, func(t *testing.T) {
			xkms.Reset()
			defer xkms.Reset()

			cfg := qrdbBarrierConfig(t)
			cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
			if badInvite {
				// Refused by one of the last steps of New, with the node up.
				cfg.Invite = &config.InviteConfig{DefaultTTL: "not-a-duration"}
			}

			adv := &lockProbeAdvertiser{}
			builds := 0
			hn, err := StartHostNode(HostNodeConfig{Config: cfg, Options: []Option{func(s *Server) {
				adv.s = s
				s.nodeOptionsObserver = func([]qrdbserver.ServerOption, []qrdbnode.NodeOption) {
					builds++
					s.raftClusterAdvertiser = adv
				}
			}}})
			if badInvite {
				var parseErr *InviteConfigParseError
				require.ErrorAs(t, err, &parseErr)
			} else {
				require.NoError(t, err)
				require.Zero(t, adv.stops.Load(), "it runs as long as the node")
				require.NoError(t, hn.Server.Shutdown())
			}

			require.Equal(t, int32(1), adv.stops.Load(), "stopped once, with the node")
			require.Zero(t, adv.locked.Load(), "stopped without the server's lock")
			require.Equal(t, 1, builds, "the node is never reopened")
			require.Nil(t, adv.s.qrdbNode)
		})
	}
}

// TestCloseQRDBStorage_StopsTheClusterAdvertiserOnce covers the clean-up of a
// failed boot, which never reaches Shutdown: closing the storage stops the
// cluster TLS advertiser with the node, and only once.
func TestCloseQRDBStorage_StopsTheClusterAdvertiserOnce(t *testing.T) {
	s := newQRDBTestServer(t)
	require.NotNil(t, s.qrdbNode)
	adv := &countingAdvertiser{}
	s.raftClusterAdvertiser = adv

	require.NoError(t, s.closeQRDBStorage())
	require.Equal(t, int32(1), adv.stops.Load(), "the advertiser must stop with the node")

	require.NoError(t, s.closeQRDBStorage())
	require.Equal(t, int32(1), adv.stops.Load(), "a second close must not stop it again")
}

// TestCloseQRDBStorage_StopsTheClusterAdvertiserWithNoNode checks that the
// advertiser is stopped even when no node is left to close.
func TestCloseQRDBStorage_StopsTheClusterAdvertiserWithNoNode(t *testing.T) {
	adv := &countingAdvertiser{}
	s := &Server{
		logger:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		raftClusterAdvertiser: adv,
	}

	require.NoError(t, s.closeQRDBStorage())
	require.Equal(t, int32(1), adv.stops.Load())
}
