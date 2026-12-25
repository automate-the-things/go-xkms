package server

import (
	"context"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestServer_StartsKeyRotation proves Start runs the daemon's key-rotation
// loop, which rotates a key whose policy asks for automatic rotation once it
// is due, with no caller, and stops at Shutdown (#3266: through Start, not
// startKeyRotation).
func TestServer_StartsKeyRotation(t *testing.T) {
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
	versions, err := keyversion.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	svc.SetKeyVersionStore(versions)
	policies, err := keypolicy.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	svc.SetKeyPolicyStore(policies)

	// The loop is started by Start, as every xkmsd starts it: a Start that
	// lost the call would leave the key unrotated.
	srv.keyRotationEvery = 10 * time.Millisecond
	require.NoError(t, srv.Start())

	ctx := context.Background()
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: "scheduled", KeyType: "signing", Algorithm: "ed25519"})
	require.NoError(t, err)
	_, err = svc.SetKeyRotationPolicy(ctx, &transport.SetKeyRotationPolicyRequest{
		Backend: "software", KeyID: "scheduled",
		Policy: &transport.RotationPolicy{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: time.Now().Add(-time.Minute).Unix()},
	})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		md, err := svc.GetKeyMetadata(ctx, &transport.KeyManagementRequest{Backend: "software", KeyID: "scheduled"})
		return err == nil && md.Metadata.Version == 2
	}, 10*time.Second, 10*time.Millisecond, "the due key is rotated by the daemon")

	stopped = true
	require.NoError(t, srv.Shutdown(), "Shutdown stops the rotation loop")
}
