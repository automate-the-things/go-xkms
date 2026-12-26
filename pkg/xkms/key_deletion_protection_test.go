package xkms

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

func protect(t *testing.T, svc *XKMSService, keyID string, on *bool) *transport.KeyMetadata {
	t.Helper()
	resp, err := svc.UpdateKeyMetadata(ctxFor(""), &transport.UpdateKeyMetadataRequest{
		Backend: "software", KeyID: keyID, DeletionProtection: on,
	})
	require.NoError(t, err)
	return resp.Metadata
}

// Deletion protection is set and cleared through UpdateKeyMetadata, kept by
// an update that does not name it, read back in the metadata, and refuses
// DeleteKey before the backend is touched.
func TestDeletionProtection_SetReadBackAndRefuseDelete(t *testing.T) {
	svc := keyManagementService(t)
	// Clearing protection is audited, so the service needs a sink.
	svc.SetAuditLogger(&audittest.Recorder{})
	t.Cleanup(func() { svc.SetAuditLogger(nil) })
	ctx := ctxFor("")
	on, off := true, false

	md := protect(t, svc, "aead", &on)
	assert.True(t, md.DeletionProtection)

	// An update that does not name the setting leaves it as it is.
	resp, err := svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{Backend: "software", KeyID: "aead", Description: "kept"})
	require.NoError(t, err)
	assert.True(t, resp.Metadata.DeletionProtection)

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	assert.True(t, got.Metadata.DeletionProtection)

	err = svc.DeleteKey(ctx, "software", "aead")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrKeyDeletionProtected), "got %v", err)

	// The backend was not touched: the key still encrypts.
	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("still here")})
	require.NoError(t, err)

	md = protect(t, svc, "aead", &off)
	assert.False(t, md.DeletionProtection)
	require.NoError(t, svc.DeleteKey(ctx, "software", "aead"))
}

// TestDeletionProtection_RefusesVersionRetirement checks that retiring a
// rotated-out version of a protected key is refused before its material is
// removed: the version still decrypts older ciphertext.
func TestDeletionProtection_RefusesVersionRetirement(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	on := true

	enc, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("old")})
	require.NoError(t, err)
	_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	protect(t, svc, "aead", &on)

	_, err = svc.RetireKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "aead", Version: 1})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrKeyDeletionProtected), "got %v", err)

	_, err = svc.Decrypt(ctx, &transport.DecryptRequest{
		Backend: "software", KeyID: "aead", Ciphertext: enc.Ciphertext, Nonce: enc.Nonce, Tag: enc.Tag, GCMNonceMode: enc.GCMNonceMode, KeyVersion: enc.KeyVersion,
	})
	require.NoError(t, err, "version 1 still decrypts")
}

// Protection enabled while a deletion is between its guard and the removal
// of the key material either fails, or wins and refuses the deletion: never
// both succeed (Codex P1, #2466).
func TestDeletionProtection_ConcurrentProtectDuringDelete(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	on := true

	var protectErr error
	testHookBeforeKeyMaterialDelete = func() {
		_, protectErr = svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{
			Backend: "software", KeyID: "aead", DeletionProtection: &on,
		})
	}
	t.Cleanup(func() { testHookBeforeKeyMaterialDelete = nil })

	deleteErr := svc.DeleteKey(ctx, "software", "aead")
	require.False(t, protectErr == nil && deleteErr == nil,
		"protection was enabled and the key deleted anyway")
	if protectErr == nil {
		assert.ErrorIs(t, deleteErr, ErrKeyDeletionProtected)
		_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("kept")})
		require.NoError(t, err)
	}
}

// A key protected while it waits out its deletion window is not purged.
func TestDeletionProtection_PurgeSkipsAKeyProtectedWhilePending(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	on := true

	require.NoError(t, svc.DeleteKey(ctx, "software", "aead"))
	_, err := svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{
		Backend: "software", KeyID: "aead", DeletionProtection: &on,
	})
	require.NoError(t, err)

	purged, err := svc.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.DefaultDeletionWindow+time.Minute))
	require.NoError(t, err)
	assert.Empty(t, purged, "a protected key was purged")
	_, err = svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err, "the protected key is still there")
}
