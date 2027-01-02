//go:build gcpkms

package gcpkms

import (
	"context"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
)

// versionsKMS returns a mock whose ListCryptoKeyVersions answers with one
// version per state, or with err.
func versionsKMS(asked *string, err error, states ...kmspb.CryptoKeyVersion_CryptoKeyVersionState) *MockKMSClient {
	m := newAdoptKMS()
	m.ListCryptoKeyVersionsFunc = func(_ context.Context, req *kmspb.ListCryptoKeyVersionsRequest, _ ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
		*asked = req.Parent
		var versions []*kmspb.CryptoKeyVersion
		for _, state := range states {
			versions = append(versions, &kmspb.CryptoKeyVersion{Name: req.Parent + "/cryptoKeyVersions/1", State: state})
		}
		return versions, err
	}
	return m
}

const inspectionKeyName = "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/inspection-ca"

func TestKeyDestroyed(t *testing.T) {
	const (
		enabled   = kmspb.CryptoKeyVersion_ENABLED
		scheduled = kmspb.CryptoKeyVersion_DESTROY_SCHEDULED
		destroyed = kmspb.CryptoKeyVersion_DESTROYED
	)
	for name, tc := range map[string]struct {
		states []kmspb.CryptoKeyVersion_CryptoKeyVersionState
		err    error
		want   bool
		// wantErr is what both methods return, noKey what
		// KeyDestructionID alone does.
		wantErr, noKey error
	}{
		"enabled":                       {states: []kmspb.CryptoKeyVersion_CryptoKeyVersionState{enabled}},
		"scheduled":                     {states: []kmspb.CryptoKeyVersion_CryptoKeyVersionState{scheduled}},
		"one destroyed, one scheduled":  {states: []kmspb.CryptoKeyVersion_CryptoKeyVersionState{destroyed, scheduled}},
		"state not told":                {states: []kmspb.CryptoKeyVersion_CryptoKeyVersionState{0}},
		"destroyed":                     {states: []kmspb.CryptoKeyVersion_CryptoKeyVersionState{destroyed, destroyed}, want: true},
		"key no longer exists":          {err: status.Error(codes.NotFound, "gone"), want: true, noKey: backend.ErrKeyNotFound},
		"answer refused":                {err: status.Error(codes.PermissionDenied, "no"), wantErr: ErrKeyRetrievalFailed},
		"answer refused, versions told": {states: []kmspb.CryptoKeyVersion_CryptoKeyVersionState{destroyed}, err: status.Error(codes.Unavailable, "no"), wantErr: ErrKeyRetrievalFailed},
		"no version shown":              {wantErr: ErrKeyRetrievalFailed},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			var asked string
			b := newAdoptBackend(t, versionsKMS(&asked, tc.err, tc.states...))
			gone, err := b.KeyDestroyed(ctx, inspectionKeyName)
			require.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, gone)
			assert.Equal(t, inspectionKeyName, asked)

			id, err := b.KeyDestructionID(ctx, adoptRSAAttrs("inspection-ca"))
			if tc.wantErr != nil || tc.noKey != nil {
				require.Error(t, err)
				assert.Equal(t, tc.noKey != nil, status.Code(tc.err) == codes.NotFound)
				if tc.noKey != nil {
					require.ErrorIs(t, err, tc.noKey)
				} else {
					assert.NotErrorIs(t, err, backend.ErrKeyNotFound)
				}
				assert.Empty(t, id)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, inspectionKeyName, id)
		})
	}
}

// A key ring other than the key's own does not have the key either: such an ID
// is refused before Cloud KMS is asked.
func TestKeyDestroyed_ForeignID(t *testing.T) {
	var asked string
	b := newAdoptBackend(t, versionsKMS(&asked, status.Error(codes.NotFound, "gone")))
	for _, id := range []string{
		"", "inspection-ca",
		"projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/",
		"projects/test-project/locations/us-central1/keyRings/other/cryptoKeys/inspection-ca",
		inspectionKeyName + "/cryptoKeyVersions/1",
	} {
		gone, err := b.KeyDestroyed(context.Background(), id)
		require.ErrorIs(t, err, ErrInvalidKeyAttributes, "ID %q", id)
		assert.False(t, gone)
	}
	assert.Empty(t, asked)
}

func TestKeyDestroyed_Closed(t *testing.T) {
	b := newAdoptBackend(t, newAdoptKMS())
	b.client = nil
	gone, err := b.KeyDestroyed(context.Background(), inspectionKeyName)
	require.ErrorIs(t, err, ErrNotInitialized)
	assert.False(t, gone)
	_, err = b.KeyDestructionID(context.Background(), adoptRSAAttrs("inspection-ca"))
	require.ErrorIs(t, err, ErrNotInitialized)
	_, err = b.KeyDestructionID(context.Background(), nil)
	require.ErrorIs(t, err, ErrInvalidKeyAttributes)
}
