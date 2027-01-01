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
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestServer_StartsKeyPurge proves Start runs the daemon's key-purge loop:
// on every tick, with no caller, it removes the keys whose deletion window
// has passed and leaves a key still inside its window, and it stops at
// Shutdown.
func TestServer_StartsKeyPurge(t *testing.T) {
	t.Cleanup(xkms.Reset)
	xkms.Reset()
	cfg := createMinimalConfig(t)
	// First boot binds the bootstrap admin's certificate from the CA;
	// without it the embedded node serves no data plane.
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			require.NoError(t, srv.Shutdown())
		}
	})
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	policies, err := keypolicy.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	svc.SetKeyPolicyStore(policies)

	ctx := context.Background()
	generate := func(keyID string) {
		_, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: keyID, KeyType: "signing", Algorithm: "ed25519"})
		require.NoError(t, err)
		_, err = svc.GetKey(ctx, "software", keyID)
		require.NoError(t, err)
	}
	// purged schedules keyID's deletion with a window that has already
	// passed and waits for the daemon to remove the key.
	purged := func(keyID string) {
		rec := keypolicy.Implicit(keyID, "software")
		require.NoError(t, rec.ScheduleDeletion(keypolicy.MinDeletionWindow, time.Now().Add(-keypolicy.MinDeletionWindow-time.Minute)))
		require.NoError(t, policies.Put(ctx, "", rec))
		require.Eventually(t, func() bool {
			_, err := svc.GetKey(ctx, "software", keyID)
			return errors.Is(err, xkms.ErrKeyNotFound)
		}, 10*time.Second, 10*time.Millisecond, "the due key %q is purged by the daemon", keyID)
	}
	for _, keyID := range []string{"waiting", "due", "due-later"} {
		generate(keyID)
	}
	_, err = svc.ScheduleKeyDeletionFor(ctx, "software", "waiting", keypolicy.MinDeletionWindow)
	require.NoError(t, err)

	// The loop is started by Start, as every xkmsd starts it: a Start that
	// lost the call would leave the due keys in place.
	srv.keyPurgeEvery = 10 * time.Millisecond
	require.NoError(t, srv.Start())

	purged("due")
	// A key that falls due after an earlier purge goes too: the loop keeps
	// ticking, and by now a whole purge has passed over "waiting".
	purged("due-later")
	_, err = svc.GetKey(ctx, "software", "waiting")
	require.NoError(t, err, "a key inside its deletion window is kept")

	stopped = true
	require.NoError(t, srv.Shutdown(), "Shutdown stops the purge loop")
}
