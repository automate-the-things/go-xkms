//go:build awskms

// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package awskms

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var errLost = errors.New("connection reset")

// listingKMS is an aliasKMS that keeps the description of a key and lists its
// keys, one to a page. The first one it lists belongs to someone else.
type listingKMS struct {
	*aliasKMS
	descriptions map[string]string
}

func newListingKMS(t *testing.T) *listingKMS {
	t.Helper()
	f := &listingKMS{aliasKMS: newAliasKMS(t), descriptions: map[string]string{}}
	create, describe := f.CreateKeyFunc, f.DescribeKeyFunc
	f.CreateKeyFunc = func(ctx context.Context, in *kms.CreateKeyInput, opts ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
		out, err := create(ctx, in, opts...)
		if err == nil {
			f.descriptions[aws.ToString(out.KeyMetadata.KeyId)] = aws.ToString(in.Description)
		}
		return out, err
	}
	f.DescribeKeyFunc = func(ctx context.Context, in *kms.DescribeKeyInput, opts ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
		if aws.ToString(in.KeyId) == "foreign" {
			return nil, codedError{code: "AccessDeniedException", status: 400}
		}
		out, err := describe(ctx, in, opts...)
		if err == nil {
			out.KeyMetadata.Description = aws.String(f.descriptions[aws.ToString(out.KeyMetadata.KeyId)])
		}
		return out, err
	}
	return f
}

func (f *listingKMS) ListKeys(_ context.Context, in *kms.ListKeysInput, _ ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	ids := []string{"foreign"}
	for id := range f.descriptions {
		ids = append(ids, id)
	}
	slices.Sort(ids[1:])
	at := 0
	if in.Marker != nil {
		at = slices.Index(ids, *in.Marker)
	}
	out := &kms.ListKeysOutput{Keys: []awstypes.KeyListEntry{{KeyId: aws.String(ids[at])}}}
	if at+1 < len(ids) {
		out.Truncated, out.NextMarker = true, aws.String(ids[at+1])
	}
	return out, nil
}

// codedError is an answer of the service with an HTTP status.
type codedError struct {
	code   string
	status int
}

func (e codedError) Error() string       { return e.code }
func (e codedError) ErrorCode() string   { return e.code }
func (e codedError) HTTPStatusCode() int { return e.status }

// refusingStore is a key storage whose writes and deletions fail where
// refuse says so.
type refusingStore struct {
	storage.Backend
	refuse func(op, key string) error
}

func (s *refusingStore) Put(ctx context.Context, key string, value []byte) error {
	if err := s.refuse("put", key); err != nil {
		return err
	}
	return s.Backend.Put(ctx, key, value)
}

func (s *refusingStore) Delete(ctx context.Context, key string) error {
	if err := s.refuse("delete", key); err != nil {
		return err
	}
	return s.Backend.Delete(ctx, key)
}

// newIntentBackend returns a backend over client, its key storage, and
// attributes of a key that must get its alias.
func newIntentBackend(t *testing.T, client KMSClient) (*Backend, *refusingStore, *types.KeyAttributes) {
	t.Helper()
	store := &refusingStore{Backend: storage.New(), refuse: func(string, string) error { return nil }}
	b, err := NewBackendWithClient(&Config{Region: "us-east-1", KeyStorage: store, CertStorage: storage.New()}, client)
	require.NoError(t, err)
	attrs := adoptAttrs("tls-server")
	attrs.Custody = types.KeyCustodyModeExternal
	return b, store, attrs
}

func requireNoIntent(t *testing.T, store storage.Backend) {
	t.Helper()
	_, err := store.Get(t.Context(), orphanPrefix+"tls-server")
	require.ErrorIs(t, err, storage.ErrNotFound, "the intent is cleared")
}

// ageIntent makes the open intent an hour older.
func ageIntent(t *testing.T, store storage.Backend) {
	t.Helper()
	data, err := store.Get(t.Context(), orphanPrefix+"tls-server")
	require.NoError(t, err)
	var intent map[string]any
	require.NoError(t, json.Unmarshal(data, &intent))
	intent["started"] = time.Now().Add(-time.Hour)
	data, err = json.Marshal(intent)
	require.NoError(t, err)
	require.NoError(t, store.Put(t.Context(), orphanPrefix+"tls-server", data))
}

// TestCreateIntent_DeletionAndRecordWriteFail requires a retry to make no
// second key while the first one has no alias, cannot be deleted, and its key
// ID could not be stored either (go-xkms#3061).
func TestCreateIntent_DeletionAndRecordWriteFail(t *testing.T) {
	fake := newListingKMS(t)
	b, store, attrs := newIntentBackend(t, fake)
	createAlias, schedule := fake.CreateAliasFunc, fake.ScheduleKeyDeletionFunc
	noAlias, noDeletion, noWrite := errors.New("no alias"), errors.New("no deletion"), errors.New("no write")
	fake.CreateAliasFunc = func(context.Context, *kms.CreateAliasInput, ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
		return nil, noAlias
	}
	fake.ScheduleKeyDeletionFunc = func(context.Context, *kms.ScheduleKeyDeletionInput, ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
		return nil, noDeletion
	}
	store.refuse = func(string, string) error {
		if fake.next > 0 {
			return noWrite
		}
		return nil
	}

	_, err := b.CreateKey(attrs)
	require.ErrorIs(t, err, noAlias)
	require.ErrorIs(t, err, noDeletion)
	require.ErrorIs(t, err, noWrite)

	for range 2 {
		_, err = b.CreateKey(attrs)
		require.ErrorIs(t, err, noDeletion)
		require.ErrorContains(t, err, "key-1")
		require.Equal(t, 1, fake.next, "no second key is made")
	}

	fake.CreateAliasFunc, fake.ScheduleKeyDeletionFunc = createAlias, schedule
	store.refuse = func(string, string) error { return nil }
	keyID, err := b.CreateKey(attrs)
	require.NoError(t, err)
	require.Equal(t, "key-2", keyID)
	require.Equal(t, map[string]bool{"key-1": true}, fake.pending)
	requireNoIntent(t, store)
}

// TestCreateIntent_NotStored requires a create to make no key when it cannot
// store that it is about to.
func TestCreateIntent_NotStored(t *testing.T) {
	fake := newListingKMS(t)
	b, store, attrs := newIntentBackend(t, fake)
	noWrite := errors.New("no write")
	store.refuse = func(string, string) error { return noWrite }

	_, err := b.CreateKey(attrs)
	require.ErrorIs(t, err, noWrite)
	require.ErrorIs(t, err, ErrMetadataStorage)
	require.Zero(t, fake.next)
}

// TestCreateIntent_CrashBeforeRequest requires an intent without a key to
// block the name only for as long as the key could still be missing from the
// listing.
func TestCreateIntent_CrashBeforeRequest(t *testing.T) {
	fake := newListingKMS(t)
	b, store, attrs := newIntentBackend(t, fake)
	create := fake.CreateKeyFunc
	fake.CreateKeyFunc = func(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
		return nil, errLost
	}
	_, err := b.CreateKey(attrs)
	require.ErrorIs(t, err, errLost)

	fake.CreateKeyFunc = create
	_, err = b.CreateKey(attrs)
	require.ErrorIs(t, err, ErrKeyRetrievalFailed)
	require.Zero(t, fake.next, "the key of the first request may only not be listed yet")

	ageIntent(t, store)
	keyID, err := b.CreateKey(attrs)
	require.NoError(t, err)
	require.Equal(t, "key-1", keyID)
	require.Empty(t, fake.pending)
	requireNoIntent(t, store)
}

// TestCreateIntent_CrashAfterRequest requires the key of a request whose
// response was lost to be found by its description and deleted before another
// one is made.
func TestCreateIntent_CrashAfterRequest(t *testing.T) {
	fake := newListingKMS(t)
	b, store, attrs := newIntentBackend(t, fake)
	_, err := b.CreateKey(adoptAttrs("other"))
	require.NoError(t, err)
	create := fake.CreateKeyFunc
	fake.CreateKeyFunc = func(ctx context.Context, in *kms.CreateKeyInput, opts ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
		_, err := create(ctx, in, opts...)
		return nil, errors.Join(errLost, err)
	}
	_, err = b.CreateKey(attrs)
	require.ErrorIs(t, err, errLost)
	require.Equal(t, 2, fake.next)

	fake.CreateKeyFunc = create
	keyID, err := b.CreateKey(attrs)
	require.NoError(t, err)
	require.Equal(t, "key-3", keyID)
	require.Equal(t, map[string]bool{"key-2": true}, fake.pending)
	requireNoIntent(t, store)
}

// TestCreateIntent_RequestRefused requires a create the service refused to
// leave no intent, so the next one need not wait.
func TestCreateIntent_RequestRefused(t *testing.T) {
	fake := newListingKMS(t)
	b, store, attrs := newIntentBackend(t, fake)
	create := fake.CreateKeyFunc
	refused := codedError{code: "AccessDeniedException", status: 400}
	fake.CreateKeyFunc = func(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
		return nil, refused
	}
	_, err := b.CreateKey(attrs)
	require.ErrorIs(t, err, refused)
	requireNoIntent(t, store)

	fake.CreateKeyFunc = create
	_, err = b.CreateKey(attrs)
	require.NoError(t, err)
}

// TestCreateIntent_NamedKeyIsKept requires an intent left open next to a key
// that has its alias, with or without its record, never to delete that key.
func TestCreateIntent_NamedKeyIsKept(t *testing.T) {
	failed := errors.New("storage failed")
	t.Run("no record", func(t *testing.T) {
		fake := newListingKMS(t)
		b, store, attrs := newIntentBackend(t, fake)
		store.refuse = func(op, key string) error {
			if op == "put" && !strings.HasPrefix(key, orphanPrefix) {
				return failed
			}
			return nil
		}
		_, err := b.CreateKey(attrs)
		require.ErrorIs(t, err, failed)
		store.refuse = func(string, string) error { return nil }

		_, err = b.CreateKey(attrs)
		require.ErrorIs(t, err, backend.ErrKeyAlreadyExists)
		require.Equal(t, 1, fake.next)
		describeAs(fake.aliasKMS, awstypes.KeySpecEccNistP256, awstypes.KeyUsageTypeSignVerify)
		require.NoError(t, b.AdoptKey(t.Context(), attrs))
		_, err = b.Signer(t.Context(), attrs)
		require.NoError(t, err)
		require.Empty(t, fake.pending)
	})
	t.Run("intent not cleared", func(t *testing.T) {
		fake := newListingKMS(t)
		b, store, attrs := newIntentBackend(t, fake)
		store.refuse = func(op, _ string) error {
			if op == "delete" {
				return failed
			}
			return nil
		}
		_, err := b.CreateKey(attrs)
		require.NoError(t, err, "the key is complete")
		store.refuse = func(string, string) error { return nil }

		_, err = b.CreateKey(attrs)
		require.ErrorIs(t, err, backend.ErrKeyAlreadyExists)
		require.False(t, fake.pending["key-1"], "the recorded key is kept")
		requireNoIntent(t, store)
	})
}

// TestCreateIntent_BareKeyID requires the form an earlier release stored, the
// key ID alone, to be settled too.
func TestCreateIntent_BareKeyID(t *testing.T) {
	fake := newListingKMS(t)
	b, store, attrs := newIntentBackend(t, fake)
	left, err := fake.CreateKey(t.Context(), &kms.CreateKeyInput{})
	require.NoError(t, err)
	require.NoError(t, store.Put(t.Context(), orphanPrefix+"tls-server", []byte(aws.ToString(left.KeyMetadata.KeyId))))

	keyID, err := b.CreateKey(attrs)
	require.NoError(t, err)
	require.Equal(t, "key-2", keyID)
	require.Equal(t, map[string]bool{"key-1": true}, fake.pending)
	requireNoIntent(t, store)
}

// TestCreateIntent_ClientListsNoKeys requires a client that cannot look for
// the key of an interrupted create to be refused.
func TestCreateIntent_ClientListsNoKeys(t *testing.T) {
	fake := newAliasKMS(t)
	b, _, attrs := newIntentBackend(t, fake)
	create := fake.CreateKeyFunc
	fake.CreateKeyFunc = func(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
		return nil, errLost
	}
	_, err := b.CreateKey(attrs)
	require.ErrorIs(t, err, errLost)

	fake.CreateKeyFunc = create
	_, err = b.CreateKey(attrs)
	require.ErrorIs(t, err, errors.ErrUnsupported)
	require.Zero(t, fake.next)
}
