package xkms

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// A rotation whose reconciliation was deferred to the next use schedules the
// next rotation from when the committed version was created, not from when
// that use happened to run.
func TestKeyRotation_DeferredReconciliationSchedulesFromTheVersion(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	_, err := svc.SetKeyRotationPolicy(ctx, &transport.SetKeyRotationPolicyRequest{
		Backend: "software", KeyID: "aead", Policy: &transport.RotationPolicy{Enabled: true, IntervalSeconds: 3600},
	})
	require.NoError(t, err)
	encrypt := func() {
		_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("x")})
		require.NoError(t, err)
	}
	encrypt()

	// The rotation commits its version but does not reconcile the policy
	// record, as when its reconciliation write lost a race.
	store := svc.keyPolicies.load()
	svc.SetKeyPolicyStore(nil)
	_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)

	k, err := svc.resolveKeyIn(ctx, "test", "software", "", "aead")
	require.NoError(t, err)
	v, err := k.record.Version(k.record.Current)
	require.NoError(t, err)
	require.False(t, v.CreatedAt.IsZero())

	// The next use runs in a later second than the rotation.
	time.Sleep(time.Until(v.CreatedAt.Truncate(time.Second).Add(1100 * time.Millisecond)))
	encrypt()

	got, err := svc.GetKeyRotationPolicy(ctx, keyRequest("aead"))
	require.NoError(t, err)
	require.NotNil(t, got.Policy)
	assert.Equal(t, v.CreatedAt.Unix()+3600, got.Policy.NextRotation)
}
