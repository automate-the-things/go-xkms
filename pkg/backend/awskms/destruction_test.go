//go:build awskms

package awskms

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/internal/leaselock/leaselocktest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

const testKeyARN = "arn:aws:kms:us-east-1:111122223333:key/"

// describeByARN makes the fake name its keys by ARN and find them by it, as
// KMS does.
func describeByARN(fake *aliasKMS) {
	describe := fake.DescribeKeyFunc
	fake.DescribeKeyFunc = func(ctx context.Context, params *kms.DescribeKeyInput, optFns ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
		id := strings.TrimPrefix(aws.ToString(params.KeyId), testKeyARN)
		out, err := describe(ctx, &kms.DescribeKeyInput{KeyId: aws.String(id)}, optFns...)
		if err != nil {
			return nil, err
		}
		out.KeyMetadata.Arn = aws.String(testKeyARN + aws.ToString(out.KeyMetadata.KeyId))
		return out, nil
	}
	schedule := fake.ScheduleKeyDeletionFunc
	fake.ScheduleKeyDeletionFunc = func(ctx context.Context, params *kms.ScheduleKeyDeletionInput, optFns ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
		scheduled := *params
		scheduled.KeyId = aws.String(strings.TrimPrefix(aws.ToString(params.KeyId), testKeyARN))
		return schedule(ctx, &scheduled, optFns...)
	}
}

// The key that was checked is the one deleted: an alias or a local record
// that names another key by then stays, and so does that key.
func TestDeleteKeyByID(t *testing.T) {
	const alias = "alias/inspection-ca"
	ctx := context.Background()
	attrs := adoptAttrs("inspection-ca")
	setup := func(t *testing.T) (*aliasKMS, *Backend, string, string) {
		t.Helper()
		fake := newAliasKMS(t)
		describeByARN(fake)
		b := newAliasReleaseBackend(t, fake)
		checked, err := b.CreateKey(attrs)
		require.NoError(t, err)
		other, err := b.CreateKey(adoptAttrs("other"))
		require.NoError(t, err)
		require.Equal(t, checked, fake.aliases[alias])
		return fake, b, checked, other
	}
	recorded := func(t *testing.T, b *Backend) bool {
		t.Helper()
		found, err := storage.KeyExists(ctx, b.config.KeyStorage, attrs.CN)
		require.NoError(t, err)
		return found
	}

	t.Run("nothing moved", func(t *testing.T) {
		fake, b, checked, other := setup(t)
		require.NoError(t, b.DeleteKeyByID(ctx, attrs, testKeyARN+checked))
		assert.True(t, fake.pending[checked])
		assert.False(t, fake.pending[other])
		assert.NotContains(t, fake.aliases, alias)
		assert.False(t, recorded(t, b))
		require.NoError(t, b.DeleteKeyByID(ctx, attrs, testKeyARN+checked), "repeated")
	})

	t.Run("alias moved, no local record", func(t *testing.T) {
		fake, _, checked, other := setup(t)
		fake.aliases[alias] = other
		b := newAliasReleaseBackend(t, fake)
		require.NoError(t, b.DeleteKeyByID(ctx, attrs, testKeyARN+checked))
		assert.True(t, fake.pending[checked])
		assert.False(t, fake.pending[other])
		assert.Equal(t, other, fake.aliases[alias])
	})

	t.Run("alias and local record moved", func(t *testing.T) {
		fake, b, checked, other := setup(t)
		require.NoError(t, b.DeleteKeyByID(ctx, attrs, testKeyARN+checked))
		replacement, err := b.CreateKey(attrs)
		require.NoError(t, err)
		require.NoError(t, b.DeleteKeyByID(ctx, attrs, testKeyARN+checked))
		assert.False(t, fake.pending[replacement])
		assert.False(t, fake.pending[other])
		assert.Equal(t, replacement, fake.aliases[alias])
		assert.True(t, recorded(t, b))
	})

	t.Run("not the ARN of a key here", func(t *testing.T) {
		fake, b, checked, _ := setup(t)
		for id, want := range map[string]error{"": ErrInvalidKeyID, checked: ErrInvalidKeyID, "arn:aws:kms:eu-west-1:111122223333:key/" + checked: ErrInvalidRegion} {
			require.ErrorIs(t, b.DeleteKeyByID(ctx, attrs, id), want, "ID %q", id)
		}
		assert.Empty(t, fake.pending)
		assert.True(t, recorded(t, b))
	})
}

// refusedLeases runs refused when a lease is asked for that another node holds.
type refusedLeases struct {
	*leaselocktest.Leases
	refused func()
}

func (l refusedLeases) AcquireLease(ctx context.Context, key string, ttl time.Duration) (qrdbsdk.Lease, error) {
	lease, err := l.Leases.AcquireLease(ctx, key, ttl)
	if err != nil {
		l.refused()
	}
	return lease, err
}

// A deletion whose caller lost its hold on the tenant while it waited for the
// lifecycle lock does not go on once the lock is free.
func TestDeleteKeyByID_CancelledWhileWaiting(t *testing.T) {
	fake := newAliasKMS(t)
	describeByARN(fake)
	keys, leases := storage.New(), leaselocktest.New()
	b := newNodeBackend(t, keys, leases, fake)
	attrs := adoptAttrs("inspection-ca")
	keyID, err := b.CreateKey(attrs)
	require.NoError(t, err)

	other, err := leases.AcquireLease(context.Background(), b.locks.Key(attrs.CN), time.Hour)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waited := false
	b.locks = leaselock.New(refusedLeases{leases, func() {
		waited = true
		cancel()
		_ = other.Release(context.Background())
	}}, lifecycleLockPrefix, testLifecycleTTL)

	require.ErrorIs(t, b.DeleteKeyByID(ctx, attrs, testKeyARN+keyID), context.Canceled)
	assert.True(t, waited)
	assert.Empty(t, fake.pending)
	assert.Contains(t, fake.aliases, "alias/inspection-ca")
	_, err = storage.GetKey(context.Background(), keys, attrs.CN)
	require.NoError(t, err)
	require.NoError(t, b.DeleteKeyByID(context.Background(), attrs, testKeyARN+keyID), "the lock was not kept")
	assert.True(t, fake.pending[keyID])
}

// The deletion takes the alias and the local record along; the key is still
// found by its ARN, and is destroyed only once KMS holds it no more.
func TestKeyDestroyed(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	describeByARN(fake)
	b := newAliasReleaseBackend(t, fake)
	attrs := adoptAttrs("inspection-ca")
	_, err := b.KeyDestructionID(ctx, attrs)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)

	keyID, err := b.CreateKey(attrs)
	require.NoError(t, err)
	id, err := b.KeyDestructionID(ctx, attrs)
	require.NoError(t, err)
	assert.Equal(t, testKeyARN+keyID, id)
	destroyed, err := b.KeyDestroyed(ctx, id)
	require.NoError(t, err)
	assert.False(t, destroyed, "a live key")

	require.NoError(t, b.DeleteKey(ctx, attrs))
	_, err = b.KeyDestructionID(ctx, attrs)
	require.ErrorIs(t, err, backend.ErrKeyNotFound, "the name leads to the key no more")
	destroyed, err = b.KeyDestroyed(ctx, id)
	require.NoError(t, err)
	assert.False(t, destroyed, "a key pending deletion")

	fake.mu.Lock()
	delete(fake.pub, keyID)
	fake.mu.Unlock()
	destroyed, err = b.KeyDestroyed(ctx, id)
	require.NoError(t, err)
	assert.True(t, destroyed)
}

// A key whose local record is lost is named through its alias, by the ARN of
// the key and not by the alias.
func TestKeyDestructionID_ThroughAlias(t *testing.T) {
	fake := newAliasKMS(t)
	describeByARN(fake)
	attrs := adoptAttrs("inspection-ca")
	keyID, err := newAliasReleaseBackend(t, fake).CreateKey(attrs)
	require.NoError(t, err)
	id, err := newAliasReleaseBackend(t, fake).KeyDestructionID(context.Background(), attrs)
	require.NoError(t, err)
	assert.Equal(t, testKeyARN+keyID, id)
}

// An answer that does not say that the key is gone is an error, never the end
// of the key.
func TestKeyDestroyed_Unreadable(t *testing.T) {
	errDenied := errors.New("AccessDeniedException: kms:DescribeKey")
	for name, tc := range map[string]struct {
		out  *kms.DescribeKeyOutput
		err  error
		want error
	}{
		"refused":           {err: errDenied, want: errDenied},
		"no answer":         {want: ErrMalformedResponse},
		"no key in answer":  {out: &kms.DescribeKeyOutput{}, want: ErrMalformedResponse},
		"key without an ID": {out: &kms.DescribeKeyOutput{KeyMetadata: &awstypes.KeyMetadata{}}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			fake := newAliasKMS(t)
			b := newAliasReleaseBackend(t, fake)
			attrs := adoptAttrs("inspection-ca")
			_, err := b.CreateKey(attrs)
			require.NoError(t, err)
			fake.DescribeKeyFunc = func(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
				return tc.out, tc.err
			}
			destroyed, err := b.KeyDestroyed(ctx, testKeyARN+"key-1")
			assert.False(t, destroyed)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
			}
			id, err := b.KeyDestructionID(ctx, attrs)
			require.Error(t, err)
			assert.NotErrorIs(t, err, backend.ErrKeyNotFound)
			assert.Empty(t, id)
		})
	}
}

// KMS does not find a key of another region or account either: such an ID is
// refused before KMS is asked.
func TestKeyDestroyed_ForeignID(t *testing.T) {
	fake := newAliasKMS(t)
	fake.DescribeKeyFunc = func(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
		t.Error("KMS was asked")
		return nil, &awstypes.NotFoundException{}
	}
	b := newAliasReleaseBackend(t, fake)
	for id, want := range map[string]error{
		"":        ErrInvalidKeyID,
		"key-1":   ErrInvalidKeyID,
		"alias/a": ErrInvalidKeyID,
		"arn:aws:kms:us-east-1:111122223333:alias/a":   ErrInvalidKeyID,
		"arn:aws:kms:us-east-1::key/key-1":             ErrInvalidKeyID,
		"arn:aws:kms:eu-west-1:111122223333:key/key-1": ErrInvalidRegion,
	} {
		destroyed, err := b.KeyDestroyed(context.Background(), id)
		require.ErrorIs(t, err, want, "ID %q", id)
		assert.False(t, destroyed)
	}
}
