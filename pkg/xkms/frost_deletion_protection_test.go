//go:build frost

package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// A FROST key protected through UpdateKeyMetadata cannot be deleted through
// the FrostDeleteKey RPC: the refusal happens before the backend is touched,
// so the key stays usable.
func TestFrostDeleteKey_RefusesProtectedKey(t *testing.T) {
	svc := setupFrostService(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	// Clearing protection is audited, so the service needs a sink.
	svc.SetAuditLogger(&audittest.Recorder{})
	ctx := context.Background()
	frostGenerate(t, svc, ctx, "guarded")

	on, off := true, false
	resp, err := svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{
		Backend: "frost", KeyID: "guarded", DeletionProtection: &on,
	})
	require.NoError(t, err)
	require.True(t, resp.Metadata.DeletionProtection)

	err = svc.FrostDeleteKey(ctx, "guarded")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeyDeletionProtected)

	_, err = svc.FrostGetKey(ctx, "guarded")
	require.NoError(t, err, "a refused deletion leaves the key in place")

	_, err = svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{
		Backend: "frost", KeyID: "guarded", DeletionProtection: &off,
	})
	require.NoError(t, err)
	require.NoError(t, svc.FrostDeleteKey(ctx, "guarded"))
	_, err = svc.FrostGetKey(ctx, "guarded")
	assert.ErrorIs(t, err, ErrKeyNotFound)
}
