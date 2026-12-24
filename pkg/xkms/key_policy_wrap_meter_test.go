package xkms

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Only an authenticated-encryption wrap (AES-GCM) invokes the function the
// safety limit bounds: AES key wraps under the same key are counted as uses
// but leave its AEAD allowance untouched.
func TestWrapKeyByID_NonAEADWrapDoesNotConsumeTheAEADAllowance(t *testing.T) {
	ctx := context.Background()
	store, err := keypolicy.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(store)
	kek := storeSymmetricKey(t, svc, "kek")
	target := storeSymmetricKey(t, svc, "target")
	_, err = svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: kek, MaxOperations: 1})
	require.NoError(t, err)

	wrap := func(alg types.KeyWrapAlgorithm) error {
		_, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
			WrappingKeyID: kek, WrappingKeyBackend: "software", TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(alg),
		})
		return err
	}
	require.NoError(t, wrap(types.WrapAESKW))
	require.NoError(t, wrap(types.WrapAESKWP))
	require.NoError(t, wrap(types.WrapAESGCM), "the AES key wraps used up the AEAD allowance")
	require.Error(t, wrap(types.WrapAESGCM), "a second AEAD wrap is past the limit")

	got, err := svc.GetKeyMetadata(ctx, keyRequest(kek))
	require.NoError(t, err)
	require.NotNil(t, got.Metadata.UsageStats)
	require.Equal(t, uint64(3), got.Metadata.UsageStats.Uses)
}
