package xkms

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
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
