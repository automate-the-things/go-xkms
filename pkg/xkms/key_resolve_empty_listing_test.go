package xkms

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// vanishingBackend lists the keys as a rotation and a concurrent delete
// interleave: the first listing misses the newest version (the rotation had
// not yet created it), and every later listing is empty (the key was deleted).
type vanishingBackend struct {
	Backend
	missing string
	calls   atomic.Int64
}

func (b *vanishingBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if b.calls.Add(1) > 1 {
		return nil, nil
	}
	keys, err := b.Backend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := keys[:0:0]
	for _, k := range keys {
		if k.CN != b.missing {
			out = append(out, k)
		}
	}
	return out, nil
}

// A key deleted between the two listings of a resolution is reported missing
// with the typed error; admitting a use never panics on the empty second
// listing.
func TestResolveKey_KeyDeletedBetweenListingsIsMissing(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	_, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	vb := &vanishingBackend{Backend: svc.backends["software"], missing: "aead--v2"}
	svc.backends["software"] = vb

	var k *versionedKey
	require.NotPanics(t, func() {
		k, err = svc.resolveKeyOf(ctx, vb, "software", "aead", nil)
		if k != nil {
			// Admission classifies the key before any use reaches the backend.
			aeadKey(k)
		}
	})
	assert.Equal(t, int64(2), vb.calls.Load(), "the second listing never ran")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrKeyNotFound), "got %v", err)
	assert.Nil(t, k)
}
