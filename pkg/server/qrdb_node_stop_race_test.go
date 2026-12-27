package server

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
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
