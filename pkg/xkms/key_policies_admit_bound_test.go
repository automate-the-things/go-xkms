package xkms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestAdmitKeyUse_BoundedRetryUnderPermanentConflict checks that a use whose
// guarded save never succeeds gives up after a bounded number of attempts
// with KeyPolicyConflictError, even under a context with no deadline,
// instead of retrying forever while it holds the key's lock.
func TestAdmitKeyUse_BoundedRetryUnderPermanentConflict(t *testing.T) {
	svc := keyManagementService(t)

	// The hook stops losing after a generous number of saves, so an
	// unbounded loop ends (and the test fails) instead of hanging.
	const giveUpAfter = 2 * maxPolicyUseAttempts
	saves := 0
	testHookAdmitSwapLost = func() bool {
		saves++
		return saves < giveUpAfter
	}
	t.Cleanup(func() { testHookAdmitSwapLost = nil })

	_, err := svc.Encrypt(ctxFor(""), &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("x")})
	require.Error(t, err)
	var conflict *KeyPolicyConflictError
	require.ErrorAs(t, err, &conflict)
	assert.Equal(t, "aead", conflict.KeyID)
	assert.Equal(t, maxPolicyUseAttempts, saves)
}
