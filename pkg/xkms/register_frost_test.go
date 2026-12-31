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

//go:build frost

package xkms

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/frost"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/pkcs8"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	FactoryConfigs[BackendFROST] = func(c map[string]interface{}) (interface{}, error) { return frostFactoryConfig(c) }
}

// TestNewFROSTKeyProvider_PlaintextDenied proves that, with no protected key
// store source configured, newFROSTKeyProvider fails closed with the pkcs8
// backend's typed plaintext-denial error rather than silently persisting the
// FROST wrapping key in the clear (go-xkms#1237). This is the exact failure
// reported in #1237: the factory built its internal PKCS#8 secret store with
// no way to ever allow plaintext, so seal.EnsurePrivateSealKey always failed.
func TestNewFROSTKeyProvider_PlaintextDenied(t *testing.T) {
	_, err := newFROSTKeyProvider(map[string]interface{}{})
	require.Error(t, err)
	require.True(t, errors.Is(err, pkcs8.ErrPlaintextKeyNotAllowed),
		"expected pkcs8.ErrPlaintextKeyNotAllowed, got %v (%T)", err, err)

	// A nil config map must behave identically to an empty one: fail closed,
	// never fall back to plaintext by omission.
	_, err = newFROSTKeyProvider(nil)
	require.Error(t, err)
	require.True(t, errors.Is(err, pkcs8.ErrPlaintextKeyNotAllowed),
		"expected pkcs8.ErrPlaintextKeyNotAllowed, got %v (%T)", err, err)
}

// A threshold above the participant total is rejected by frost.NewBackend,
// and the factory returns a nil interface, not one holding a nil pointer.
func TestNewFROSTKeyProvider_ThresholdAboveTotalReturnsNil(t *testing.T) {
	kp, err := newFROSTKeyProvider(map[string]interface{}{
		"allow_plaintext_keys": true,
		"default_threshold":    4,
		"default_total":        3,
	})
	require.Error(t, err)
	require.True(t, kp == nil, "the factory must return a nil KeyProvider, got %#v", kp)
}

// newHostSecretBackend returns a software backend over its own memory, as a
// host that seals FROST shares with it has.
func newHostSecretBackend(t *testing.T) types.SealingKeyProvider {
	t.Helper()
	kp, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	provider, ok := kp.(types.SealingKeyProvider)
	require.True(t, ok)
	return provider
}

// TestFROSTFactory_UsesHostSecretBackendAndDAOs proves that the shares are
// sealed by the host's backend and kept in the host's database: a second
// backend over both reads them back, one over another secret backend does not,
// and one over another database does not find them.
func TestFROSTFactory_UsesHostSecretBackendAndDAOs(t *testing.T) {
	const keyID = "host-objects"
	ctx := t.Context()
	secretBackend := newHostSecretBackend(t)
	daos := dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore())

	build := func(provider types.SealingKeyProvider, daos *qrdbsdk.DAOFactory) *frost.FrostBackend {
		config := map[string]interface{}{
			"secret_backend":          "software",
			"secret_backend_provider": provider,
			"default_total":           2,
			"participant_id":          1,
		}
		if daos != nil {
			config["daos"] = daos
		}
		kp, err := newFROSTKeyProvider(config)
		require.NoError(t, err)
		fb, ok := kp.(*frost.FrostBackend)
		require.True(t, ok, "newFROSTKeyProvider must return a *frost.FrostBackend, got %T", kp)
		return fb
	}

	first := build(secretBackend, daos)
	_, err := secretBackend.GetKey(ctx, frost.AsymmetricSecretSealKeyAttributes(types.StoreSoftware))
	require.NoError(t, err, "the seal key must be in the host's backend")

	packages, _, err := frost.NewTrustedDealer().Generate(frost.FrostConfig{
		Threshold: 2, Total: 2, Algorithm: types.FrostAlgorithmEd25519, ParticipantID: 1,
	})
	require.NoError(t, err)
	require.NoError(t, first.KeyStore().StoreKeyPackage(ctx, keyID, packages[0], &frost.KeyMetadata{
		KeyID: keyID, Algorithm: types.FrostAlgorithmEd25519, Threshold: 2, Total: 2,
		ParticipantID: 1, CreatedAt: time.Now().Unix(), SecretBackendType: types.BackendTypeSoftware,
	}))

	loaded, _, err := build(secretBackend, daos).KeyStore().LoadKeyPackage(ctx, keyID, 1)
	require.NoError(t, err)
	require.Equal(t, packages[0].SecretShare, loaded.SecretShare)

	_, _, err = build(newHostSecretBackend(t), daos).KeyStore().LoadKeyPackage(ctx, keyID, 1)
	require.Error(t, err, "another backend must not open the share")
	exists, err := build(secretBackend, nil).KeyStore().KeyExists(ctx, keyID)
	require.NoError(t, err)
	require.False(t, exists)
}

// sealKeyRecorder is a secret backend of the type it reports that records the
// symmetric seal key it is asked to create.
type sealKeyRecorder struct {
	types.SealingKeyProvider
	reports types.BackendType
	created *types.KeyAttributes
}

func (r *sealKeyRecorder) Type() types.BackendType { return r.reports }

func (r *sealKeyRecorder) GetSymmetricKey(context.Context, *types.KeyAttributes) (types.SymmetricKey, error) {
	return nil, backend.ErrKeyNotFound
}

func (r *sealKeyRecorder) AdoptKey(context.Context, *types.KeyAttributes) error {
	return backend.ErrKeyNotFound
}

func (r *sealKeyRecorder) GenerateSymmetricKey(_ context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	r.created = attrs
	return nil, nil
}

func (r *sealKeyRecorder) SymmetricEncrypter(context.Context, *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	return nil, backend.ErrKeyNotFound
}

func (r *sealKeyRecorder) SRKAttributes() *types.KeyAttributes {
	return &types.KeyAttributes{CN: "platform-srk", StoreType: types.StoreTPM2}
}

// requireShareKey requires that created is the key want identifies, held in
// custody.
func requireShareKey(t *testing.T, want, created *types.KeyAttributes, custody types.KeyCustodyMode) {
	t.Helper()
	require.NotNil(t, created)
	require.Equal(t, custody, created.Custody)
	plain := *created
	plain.Custody = want.Custody
	require.Equal(t, want, &plain)
}

// TestFROSTFactory_SealKeyOfEachSecretBackend proves which seal key each
// secret backend xkmsd accepts gets, and that no other name is taken.
func TestFROSTFactory_SealKeyOfEachSecretBackend(t *testing.T) {
	for name, storeType := range map[BackendType]types.StoreType{
		BackendPKCS11: types.StorePKCS11, BackendAWSKMS: types.StoreAWSKMS, BackendGCPKMS: types.StoreGCPKMS,
		BackendAzureKV: types.StoreAzureKV, BackendVault: types.StoreVault,
	} {
		provider := &sealKeyRecorder{SealingKeyProvider: newHostSecretBackend(t), reports: types.BackendType(name)}
		cfg, err := frostFactoryConfig(map[string]interface{}{
			"secret_backend": string(name), "secret_backend_provider": provider,
		})
		require.NoError(t, err, name)
		require.Equal(t, frost.SymmetricSecretSealKeyAttributes(storeType), cfg.SecretSealKeyAttributes, name)
		custody := types.KeyCustodyMode("")
		if name == BackendAWSKMS {
			// Its record may be in memory only: found again by its alias.
			custody = types.KeyCustodyModeExternal
		}
		requireShareKey(t, cfg.SecretSealKeyAttributes, provider.created, custody)
	}

	tpm := &sealKeyRecorder{SealingKeyProvider: newHostSecretBackend(t), reports: types.BackendTypeTPM2}
	cfg, err := frostFactoryConfig(map[string]interface{}{"secret_backend": "tpm2", "secret_backend_provider": tpm})
	require.NoError(t, err)
	require.Equal(t, frost.TPM2SecretSealKeyAttributes(tpm.SRKAttributes()), cfg.SecretSealKeyAttributes)
	require.Nil(t, tpm.created)

	for name, config := range map[string]map[string]interface{}{
		"no name":       {"secret_backend_provider": newHostSecretBackend(t)},
		"unknown name":  {"secret_backend": "frost", "secret_backend_provider": newHostSecretBackend(t)},
		"not a TPM":     {"secret_backend": "tpm2", "secret_backend_provider": newHostSecretBackend(t)},
		"no provider":   {"secret_backend": "vault", "allow_plaintext_keys": true},
		"nil provider":  {"secret_backend": "software", "secret_backend_provider": nil},
		"nil DAOs":      {"allow_plaintext_keys": true, "daos": (*qrdbsdk.DAOFactory)(nil)},
		"negative node": {"allow_plaintext_keys": true, "participant_id": -1},
	} {
		_, err := frostFactoryConfig(config)
		require.ErrorIs(t, err, ErrInvalidBackendConfigValue, name)
	}
}

// TestFROSTFactory_SecretBackendOfAnotherTypeRefused proves that a provider
// which is not the backend "secret_backend" names is refused before a key is
// made in it, and that the two names of the software type take either backend.
func TestFROSTFactory_SecretBackendOfAnotherTypeRefused(t *testing.T) {
	ctx := t.Context()
	for _, name := range []BackendType{
		BackendTPM2, BackendPKCS11, BackendAWSKMS, BackendGCPKMS, BackendAzureKV, BackendVault, BackendFROST, "",
	} {
		provider := newHostSecretBackend(t)
		_, err := frostFactoryConfig(map[string]interface{}{
			"secret_backend": string(name), "secret_backend_provider": provider,
		})
		require.ErrorIs(t, err, ErrInvalidBackendConfigValue, name)
		require.ErrorContains(t, err, "secret_backend_provider", name)
		keys, err := provider.ListKeys(ctx)
		require.NoError(t, err, name)
		require.Empty(t, keys, name)
	}

	vault := &sealKeyRecorder{SealingKeyProvider: newHostSecretBackend(t), reports: types.BackendTypeVault}
	inMemory, err := memorySecretBackend(true)
	require.NoError(t, err)
	for _, name := range []BackendType{BackendSoftware, BackendPKCS8} {
		_, err := frostFactoryConfig(map[string]interface{}{
			"secret_backend": string(name), "secret_backend_provider": vault,
		})
		require.ErrorIs(t, err, ErrInvalidBackendConfigValue, name)
		keys, err := vault.ListKeys(ctx)
		require.NoError(t, err, name)
		require.Empty(t, keys, name)

		for _, provider := range []types.SealingKeyProvider{newHostSecretBackend(t), inMemory} {
			cfg, err := frostFactoryConfig(map[string]interface{}{
				"secret_backend": string(name), "secret_backend_provider": provider,
			})
			require.NoError(t, err, "%s with %T", name, provider)
			require.Equal(t, frost.AsymmetricSecretSealKeyAttributes(types.StoreSoftware), cfg.SecretSealKeyAttributes)
		}
	}
}

// TestFROSTFactory_DAOsNeedSecretBackendProvider proves that a database is not
// taken together with the wrapping key in memory: after a restart no share in
// that database could be opened.
func TestFROSTFactory_DAOsNeedSecretBackendProvider(t *testing.T) {
	for _, config := range []map[string]interface{}{
		{},
		{"allow_plaintext_keys": true},
		{"allow_plaintext_keys": true, "secret_backend": "pkcs8"},
	} {
		config["daos"] = dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore())
		kp, err := newFROSTKeyProvider(config)
		require.ErrorIs(t, err, ErrInvalidBackendConfigValue)
		require.ErrorContains(t, err, "daos needs secret_backend_provider")
		require.True(t, kp == nil, "the factory must return a nil KeyProvider, got %#v", kp)
	}
}

// operatorKeyRecorder is an AWS KMS secret backend whose operator configured a
// key for the barrier.
type operatorKeyRecorder struct {
	sealKeyRecorder
	saved bool
}

func (*operatorKeyRecorder) OperatorSealKeyID() string { return "alias/barrier" }

func (r *operatorKeyRecorder) Save(*types.KeyAttributes, []byte, types.FSExtension, bool) error {
	r.saved = true
	return nil
}

// TestFROSTFactory_OperatorKeyIsNotTheShareKey proves that the key the operator
// configured for the barrier does not become the key FROST shares are sealed
// under: that one is made, as without the setting.
func TestFROSTFactory_OperatorKeyIsNotTheShareKey(t *testing.T) {
	provider := &operatorKeyRecorder{sealKeyRecorder: sealKeyRecorder{
		SealingKeyProvider: newHostSecretBackend(t), reports: types.BackendTypeAWSKMS,
	}}
	cfg, err := frostFactoryConfig(map[string]interface{}{
		"secret_backend": "awskms", "secret_backend_provider": provider,
	})
	require.NoError(t, err)
	require.False(t, provider.saved, "the operator's key must not be stored for the share key")
	requireShareKey(t, cfg.SecretSealKeyAttributes, provider.created, types.KeyCustodyModeExternal)
}

// TestNewFROSTKeyProvider_AllowPlaintextKeys_GenerateAndSign builds two FROST
// providers through the real factory (one per participant, mirroring a
// genuine multi-node deployment), each with "allow_plaintext_keys": true for
// its in-memory secret store -- the same opt-in newPKCS8KeyProvider exposes
// for the standalone pkcs8 backend, given here because the ephemeral,
// in-memory storage this test uses is not persisted anywhere plaintext could
// leak. It then drives a full 2-of-2 threshold-signing round: trusted-dealer
// keygen, secret-share import, nonce generation, signing, aggregation and
// verification -- proving the factory produces a fully working backend, not
// just one that avoids the plaintext error.
func TestNewFROSTKeyProvider_AllowPlaintextKeys_GenerateAndSign(t *testing.T) {
	const keyID = "register-frost-roundtrip-key"
	message := []byte("go-xkms#1237 register_frost.go factory round trip")

	newParticipant := func(participantID int) *frost.FrostBackend {
		kp, err := newFROSTKeyProvider(map[string]interface{}{
			"allow_plaintext_keys": true,
			"default_threshold":    2,
			"default_total":        2,
			"participant_id":       participantID,
		})
		require.NoError(t, err)
		fb, ok := kp.(*frost.FrostBackend)
		require.True(t, ok, "newFROSTKeyProvider must return a *frost.FrostBackend, got %T", kp)
		return fb
	}

	fb1 := newParticipant(1)
	fb2 := newParticipant(2)

	// Trusted-dealer keygen produces one package per participant, sharing a
	// single group polynomial -- the same call pkg/api/rest's dealer-mode
	// FrostGenerateKeyHandler makes.
	dealer := frost.NewTrustedDealer()
	packages, pubPkg, err := dealer.Generate(frost.FrostConfig{
		Threshold:     2,
		Total:         2,
		Algorithm:     types.FrostAlgorithmEd25519,
		ParticipantID: 1,
	})
	require.NoError(t, err)
	require.Len(t, packages, 2)

	storePackage := func(fb *frost.FrostBackend, pkg *frost.KeyPackage) {
		metadata := &frost.KeyMetadata{
			KeyID:             keyID,
			Algorithm:         types.FrostAlgorithmEd25519,
			Threshold:         2,
			Total:             2,
			ParticipantID:     pkg.ParticipantID,
			CreatedAt:         time.Now().Unix(),
			SecretBackendType: types.BackendTypeSoftware,
		}
		require.NoError(t, fb.KeyStore().StoreKeyPackage(context.Background(), keyID, pkg, metadata))
	}
	storePackage(fb1, packages[0])
	storePackage(fb2, packages[1])

	nonces1, err := fb1.GenerateNonces(keyID)
	require.NoError(t, err)
	nonces2, err := fb2.GenerateNonces(keyID)
	require.NoError(t, err)

	commitments := []*frost.Commitment{
		{ParticipantID: nonces1.ParticipantID, Commitments: nonces1.Commitments},
		{ParticipantID: nonces2.ParticipantID, Commitments: nonces2.Commitments},
	}

	share1, err := fb1.SignRound(keyID, message, nonces1, commitments)
	require.NoError(t, err)
	share2, err := fb2.SignRound(keyID, message, nonces2, commitments)
	require.NoError(t, err)

	shares := []*frost.SignatureShare{share1, share2}

	signature, err := fb1.Aggregate(keyID, message, commitments, shares)
	require.NoError(t, err)
	require.NotEmpty(t, signature)

	require.NoError(t, fb1.Verify(keyID, message, signature))

	_ = pubPkg
}
