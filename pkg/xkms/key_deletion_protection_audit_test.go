package xkms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
