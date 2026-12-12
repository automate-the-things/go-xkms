package xkms

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
)

// TestDeletionProtection_ClearingIsAudited checks the SPEC row's "clearing
// is audited": turning deletion protection off emits one audit event naming
// the key, and setting it, or an update that leaves it off, emits none.
func TestDeletionProtection_ClearingIsAudited(t *testing.T) {
	svc := keyManagementService(t)
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)
	t.Cleanup(func() { svc.SetAuditLogger(nil) })
	on, off := true, false

	protect(t, svc, "aead", &on)
	require.Empty(t, rec.Events())

	protect(t, svc, "aead", &off)
	events := rec.Events()
	require.Len(t, events, 1)
	ev := events[0]
	assert.Equal(t, "keys:deletion-protection:clear", ev.Action)
	assert.Contains(t, ev.Resource, "aead")
	assert.Equal(t, "software", ev.Details["backend"])

	// Already off: nothing is cleared, nothing is audited.
	protect(t, svc, "aead", &off)
	assert.Len(t, rec.Events(), 1)
}

// TestDeletionProtection_ClearWithoutSinkIsRefused checks that a service with
// no audit sink refuses to clear deletion protection: the clear could not be
// audited, so the key stays protected and still refuses deletion.
func TestDeletionProtection_ClearWithoutSinkIsRefused(t *testing.T) {
	svc := keyManagementService(t)
	svc.SetAuditLogger(nil)
	ctx := ctxFor("")
	on, off := true, false

	protect(t, svc, "aead", &on)

	_, err := svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{Backend: "software", KeyID: "aead", DeletionProtection: &off})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrAuditSinkRequired)

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	assert.True(t, got.Metadata.DeletionProtection, "a refused clear leaves protection set")
	assert.ErrorIs(t, svc.DeleteKey(ctx, "software", "aead"), ErrKeyDeletionProtected)
}

// TestDeletionProtection_FailedAuditLeavesProtectionSet checks that a clear
// whose audit event fails is not committed, and that a retry once the sink
// recovers audits the clear and commits it.
func TestDeletionProtection_FailedAuditLeavesProtectionSet(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	on, off := true, false
	t.Cleanup(func() { svc.SetAuditLogger(nil) })

	protect(t, svc, "aead", &on)

	svc.SetAuditLogger(&audittest.Failing{Err: errors.New("sink down")})
	_, err := svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{Backend: "software", KeyID: "aead", DeletionProtection: &off})
	require.Error(t, err)

	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	assert.True(t, got.Metadata.DeletionProtection, "an unaudited clear is not committed")
	assert.ErrorIs(t, svc.DeleteKey(ctx, "software", "aead"), ErrKeyDeletionProtected)

	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)
	md := protect(t, svc, "aead", &off)
	assert.False(t, md.DeletionProtection)
	require.Len(t, rec.Events(), 1, "the retry audits the clear")
	require.NoError(t, svc.DeleteKey(ctx, "software", "aead"))
}
