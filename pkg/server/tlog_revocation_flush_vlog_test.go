//go:build qrdb_vlog

package server

import (
	"context"
	"encoding/json"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestInitializeCA_LogsPendingRevocations restarts a node over a revocation
// that was recorded and not logged: the started node's revocation log holds
// its entry, once, without a second Revoke and after a further restart too.
func TestInitializeCA_LogsPendingRevocations(t *testing.T) {
	dataDir := t.TempDir()
	start := func() *Server {
		xkms.Reset()
		s, err := New(reproCA793Config(t, dataDir))
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Shutdown() })
		return s
	}
	defer xkms.Reset()

	s := start()
	store, err := s.caStorage(compose.StorageCARevocations)
	require.NoError(t, err)
	require.NoError(t, store.Put(context.Background(), "revocations/255.json",
		[]byte(`{"serial":"255","reason":1,"revoked_at":"2026-01-02T03:04:05Z","log_pending":true}`)))
	require.NoError(t, s.Shutdown())

	for range 2 {
		s = start()
		// Read as the node's service principal, as the CA writes: the Owner
		// role grants nothing in FIPS mode, where go-qrdb separates duties.
		ctx, err := s.qrdbNode.ServiceContext(qrdbsdk.ContextWithTenant(context.Background(), qrdbsdk.SystemTenantID))
		require.NoError(t, err)
		res, err := s.qrdbClient.Vlog().VlogGet(ctx, &vlogwire.GetRequest{Log: tlog.LogRevocation})
		require.NoError(t, err, "the revocation log exists once the CA is up")
		require.Len(t, res.Entries, 1)
		var entry map[string]any
		require.NoError(t, json.Unmarshal(res.Entries[0].Body, &entry))
		require.Equal(t, "ff", entry["serial"])
		require.NoError(t, s.Shutdown())
	}
}
