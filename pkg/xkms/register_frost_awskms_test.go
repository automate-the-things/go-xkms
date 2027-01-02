//go:build awskms && frost

// Copyright (c) 2026 Jeremy Hahn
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

package xkms

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/frost"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	barrierCMK     = "12345678-1234-1234-1234-123456789012"
	frostWrapAlias = "alias/" + frost.SecretSealKeyCN
)

// frostKMS is the state of one AWS account behind the awskms package's fake
// client. A ciphertext opens only under the key that made it.
type frostKMS struct {
	*awskms.MockKMSClient
	keys    map[string]kmstypes.KeyState
	aliases map[string]string
	created int
}

func newFrostKMS() *frostKMS {
	f := &frostKMS{
		keys:    map[string]kmstypes.KeyState{barrierCMK: kmstypes.KeyStateEnabled},
		aliases: map[string]string{},
	}
	resolve := func(name *string) (string, error) {
		id := aws.ToString(name)
		if target, ok := f.aliases[id]; ok {
			id = target
		}
		if _, ok := f.keys[id]; !ok {
			return "", &kmstypes.NotFoundException{Message: aws.String(id + " not found")}
		}
		return id, nil
	}
	f.MockKMSClient = &awskms.MockKMSClient{
		CreateKeyFunc: func(_ context.Context, in *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			// AWS KMS refuses a tag value with a control character.
			for _, tag := range in.Tags {
				if strings.ContainsFunc(aws.ToString(tag.TagValue), unicode.IsControl) {
					return nil, &kmstypes.TagException{Message: aws.String(aws.ToString(tag.TagKey) + ": invalid tag value")}
				}
			}
			return &kms.CreateKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String(f.newKey())}}, nil
		},
		CreateAliasFunc: func(_ context.Context, in *kms.CreateAliasInput, _ ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
			name := aws.ToString(in.AliasName)
			if _, ok := f.aliases[name]; ok {
				return nil, &kmstypes.AlreadyExistsException{Message: aws.String(name + " exists")}
			}
			f.aliases[name] = aws.ToString(in.TargetKeyId)
			return &kms.CreateAliasOutput{}, nil
		},
		DescribeKeyFunc: func(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
			id, err := resolve(in.KeyId)
			if err != nil {
				return nil, err
			}
			return &kms.DescribeKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{
				KeyId: aws.String(id), KeyState: f.keys[id],
				KeySpec: kmstypes.KeySpecSymmetricDefault, KeyUsage: kmstypes.KeyUsageTypeEncryptDecrypt,
			}}, nil
		},
		ScheduleKeyDeletionFunc: func(_ context.Context, in *kms.ScheduleKeyDeletionInput, _ ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
			f.keys[aws.ToString(in.KeyId)] = kmstypes.KeyStatePendingDeletion
			return &kms.ScheduleKeyDeletionOutput{KeyId: in.KeyId}, nil
		},
		EncryptFunc: func(_ context.Context, in *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
			id, err := resolve(in.KeyId)
			if err != nil {
				return nil, err
			}
			return &kms.EncryptOutput{KeyId: aws.String(id), CiphertextBlob: append([]byte(id+"|"), in.Plaintext...)}, nil
		},
		DecryptFunc: func(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
			id, err := resolve(in.KeyId)
			if err != nil {
				return nil, err
			}
			plaintext, ok := bytes.CutPrefix(in.CiphertextBlob, []byte(id+"|"))
			if !ok {
				return nil, &kmstypes.IncorrectKeyException{Message: aws.String("sealed under another key")}
			}
			return &kms.DecryptOutput{KeyId: aws.String(id), Plaintext: plaintext}, nil
		},
	}
	return f
}

// newKey makes an enabled key and returns its ID.
func (f *frostKMS) newKey() string {
	f.created++
	id := fmt.Sprintf("key-%d", f.created)
	f.keys[id] = kmstypes.KeyStateEnabled
	return id
}

// buildFROSTOverAWS builds the FROST provider over daos as a host does when it
// starts: with a new AWS provider that names the barrier's CMK and keeps its
// records in keyStorage.
func buildFROSTOverAWS(t *testing.T, client awskms.KMSClient, daos *qrdbsdk.DAOFactory, keyStorage storage.Backend) (*frost.FrostBackend, error) {
	t.Helper()
	provider, err := awskms.NewBackendWithClient(&awskms.Config{
		Region: "us-east-1", KeyID: barrierCMK, KeyStorage: keyStorage, CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)
	kp, err := newFROSTKeyProvider(map[string]interface{}{
		"secret_backend": "awskms", "secret_backend_provider": provider, "daos": daos,
		"default_total": 2, "participant_id": 1,
	})
	if err != nil {
		return nil, err
	}
	fb, ok := kp.(*frost.FrostBackend)
	require.True(t, ok, "got %T", kp)
	return fb, nil
}

// accessDenied is the plain refusal of a call by AWS.
type accessDenied string

func (e accessDenied) Error() string   { return string(e) }
func (accessDenied) ErrorCode() string { return "AccessDeniedException" }

// storeShare stores one participant's share of a new FROST key in fb and
// returns its key package.
func storeShare(t *testing.T, fb *frost.FrostBackend, keyID string) *frost.KeyPackage {
	t.Helper()
	packages, _, err := frost.NewTrustedDealer().Generate(frost.FrostConfig{
		Threshold: 2, Total: 2, Algorithm: types.FrostAlgorithmEd25519, ParticipantID: 1,
	})
	require.NoError(t, err)
	require.NoError(t, fb.KeyStore().StoreKeyPackage(t.Context(), keyID, packages[0], &frost.KeyMetadata{
		KeyID: keyID, Algorithm: types.FrostAlgorithmEd25519, Threshold: 2, Total: 2,
		ParticipantID: 1, CreatedAt: time.Now().Unix(), SecretBackendType: types.BackendTypeAWSKMS,
	}))
	return packages[0]
}

// TestFROSTFactory_AWSKeyIsFoundAfterRestart proves that a host whose AWS
// provider keeps its records in memory opens, after a restart, the shares it
// stored before: the wrapping key is found again, not made a second time, and
// it is not the barrier's CMK.
func TestFROSTFactory_AWSKeyIsFoundAfterRestart(t *testing.T) {
	const keyID = "restart"
	ctx := t.Context()
	account := newFrostKMS()
	daos := dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore())

	first, err := buildFROSTOverAWS(t, account, daos, storage.New())
	require.NoError(t, err)
	stored := storeShare(t, first, keyID)

	second, err := buildFROSTOverAWS(t, account, daos, storage.New())
	require.NoError(t, err)
	loaded, _, err := second.KeyStore().LoadKeyPackage(ctx, keyID, 1)
	require.NoError(t, err)
	require.Equal(t, stored.SecretShare, loaded.SecretShare)
	require.Equal(t, 1, account.created)
	require.Equal(t, "key-1", account.aliases[frostWrapAlias])
}

// TestFROSTFactory_AWSKeyWithoutAliasIsRefused proves that no share is sealed
// under a key that a restart could not find: a key whose alias cannot be made
// is given up and the factory fails.
func TestFROSTFactory_AWSKeyWithoutAliasIsRefused(t *testing.T) {
	denied := accessDenied("kms:CreateAlias denied")
	account := newFrostKMS()
	account.CreateAliasFunc = func(context.Context, *kms.CreateAliasInput, ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
		return nil, denied
	}
	_, err := buildFROSTOverAWS(t, account, dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()), storage.New())
	require.ErrorIs(t, err, denied)
	require.Equal(t, kmstypes.KeyStatePendingDeletion, account.keys["key-1"])
	require.Equal(t, kmstypes.KeyStateEnabled, account.keys[barrierCMK])
}

// TestFROSTFactory_AWSKeyMadeByAnotherProcess proves that a process that loses
// the creation to another one uses that one's key and gives up its own.
func TestFROSTFactory_AWSKeyMadeByAnotherProcess(t *testing.T) {
	account := newFrostKMS()
	createAlias := account.CreateAliasFunc
	account.CreateAliasFunc = func(ctx context.Context, in *kms.CreateAliasInput, opts ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
		account.aliases[aws.ToString(in.AliasName)] = account.newKey()
		return createAlias(ctx, in, opts...)
	}
	_, err := buildFROSTOverAWS(t, account, dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()), storage.New())
	require.NoError(t, err)
	require.Equal(t, kmstypes.KeyStatePendingDeletion, account.keys["key-1"])
	require.Equal(t, "key-2", account.aliases[frostWrapAlias])
	require.Equal(t, kmstypes.KeyStateEnabled, account.keys["key-2"])
}

// TestFROSTFactory_StoredAWSKeyThatIsGoneFails proves that the factory does not
// start over a stored record whose key no longer resolves.
func TestFROSTFactory_StoredAWSKeyThatIsGoneFails(t *testing.T) {
	account := newFrostKMS()
	daos := dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore())
	records := storage.New()
	_, err := buildFROSTOverAWS(t, account, daos, records)
	require.NoError(t, err)

	delete(account.keys, "key-1")
	delete(account.aliases, frostWrapAlias)
	// The record makes the alias look taken, so the factory waits for it.
	synctest.Test(t, func(t *testing.T) {
		_, err := buildFROSTOverAWS(t, account, daos, records)
		require.ErrorIs(t, err, backend.ErrKeyNotFound)
	})
	require.Equal(t, 1, account.created)
}

// TestFROSTFactory_AWSKeyWithLostAlias proves that the factory makes no second
// wrapping key while shares sealed under the first are stored, and that a store
// without shares still gets its key.
func TestFROSTFactory_AWSKeyWithLostAlias(t *testing.T) {
	for _, withShare := range []bool{true, false} {
		t.Run(fmt.Sprintf("share=%t", withShare), func(t *testing.T) {
			account := newFrostKMS()
			daos := dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore())
			first, err := buildFROSTOverAWS(t, account, daos, storage.New())
			require.NoError(t, err)
			if withShare {
				storeShare(t, first, "lost-alias")
			}
			delete(account.aliases, frostWrapAlias)

			_, err = buildFROSTOverAWS(t, account, daos, storage.New())
			if !withShare {
				require.NoError(t, err)
				require.Equal(t, "key-2", account.aliases[frostWrapAlias])
				return
			}
			require.ErrorIs(t, err, backend.ErrKeyNotFound)
			require.ErrorContains(t, err, "stored shares were sealed under a key that cannot be found")
			require.ErrorContains(t, err, frostWrapAlias)
			require.Equal(t, 1, account.created)
			require.Empty(t, account.aliases)
		})
	}
}

// unlistableStore fails every listing.
type unlistableStore struct {
	qrdbsdk.KVStore
	err error
}

func (s *unlistableStore) List(context.Context, string) ([]string, error) { return nil, s.err }

func (s *unlistableStore) Scan(context.Context, string, func(string, []byte) error) error {
	return s.err
}

// TestFROSTFactory_ListingErrorIsNoEmptyStore proves that a FROST store that
// cannot be listed is not taken for an empty one.
func TestFROSTFactory_ListingErrorIsNoEmptyStore(t *testing.T) {
	account := newFrostKMS()
	failure := errors.New("listing failed")
	daos := dao.NewStoreFactory(&unlistableStore{KVStore: qrdbsdk.NewMemoryKVStore(), err: failure})
	_, err := buildFROSTOverAWS(t, account, daos, storage.New())
	require.ErrorIs(t, err, failure)
	require.Zero(t, account.created)
}
