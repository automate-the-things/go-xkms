package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestDeletionProtection_PackageLevelDeleteRefused checks that the
// package-level DeleteKey and DeleteKeyByID, which reach the backend
// without the servicer, honour deletion protection exactly as
// XKMSService.DeleteKey does.
func TestDeletionProtection_PackageLevelDeleteRefused(t *testing.T) {
	svc := keyManagementService(t)
	on := true
	protect(t, svc, "signer", &on)

	b, err := GetBackend("software")
	require.NoError(t, err)
	listed, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	var attrs *types.KeyAttributes
	for _, ka := range listed {
		if ka.CN == "signer" {
			attrs = ka
		}
	}
	require.NotNil(t, attrs)
	attrs.Backend = "software"
	err = DeleteKey(context.Background(), attrs)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeyDeletionProtected)

	err = DeleteKeyByID(context.Background(), "software:::signer")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeyDeletionProtected)

	// The key is still there.
	_, err = svc.GetKey(ctxFor(""), "software", "signer")
	require.NoError(t, err)
}

// TestDeletionProtection_PackageDeleteChecksKeyTenant: a caller naming a
// tenant other than the key's own must not get past the protection check
// of the key the backend deletes (Codex round 6 P0).
func TestDeletionProtection_PackageDeleteChecksKeyTenant(t *testing.T) {
	svc := keyManagementService(t)
	on := true
	protect(t, svc, "signer", &on)

	b, err := GetBackend("software")
	require.NoError(t, err)
	listed, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	var attrs *types.KeyAttributes
	for _, ka := range listed {
		if ka.CN == "signer" {
			c := *ka
			attrs = &c
		}
	}
	require.NotNil(t, attrs)
	attrs.Backend = "software"
	attrs.TenantID = "some-other-tenant"
	err = DeleteKey(context.Background(), attrs)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeyDeletionProtected)

	_, err = svc.GetKey(ctxFor(""), "software", "signer")
	require.NoError(t, err)
}
