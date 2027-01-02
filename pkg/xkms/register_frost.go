//go:build frost

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

// Package xkms provides FROST threshold signing backend registration and factory.
//
// The FROST backend implements Flexible Round-Optimized Schnorr Threshold
// signatures for distributed key generation and threshold signing operations.
//
// This file is only compiled when the 'frost' build tag is specified.
package xkms

import (
	"context"
	"errors"
	"fmt"
	"math"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/frost"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/pkcs8"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	RegisterBackend(BackendFROST)
	RegisterBackendFactory(BackendFROST, newFROSTKeyProvider)
}

// newFROSTKeyProvider creates a FROST threshold signing backend KeyProvider from configuration.
//
// Supported configuration keys:
//   - "algorithm" (string): FROST ciphersuite of new keys (default: FROST-Ed25519)
//   - "default_threshold" (int): Minimum signers required (default: 2)
//   - "default_total" (int): Total number of participants (default: 3)
//   - "participant_id" (int): This node's participant ID (default: 1, or none
//     with "secret_backend_provider", as in xkmsd)
//   - "secret_backend" (string): the backend that seals the secret shares, by
//     its xkmsd name. Any but "pkcs8" needs "secret_backend_provider".
//   - "secret_backend_provider" (types.SealingKeyProvider): that backend, which
//     the host built and closes; "secret_backend" must name it, and a provider
//     of another type is refused. Its wrapping key must outlive the shares in
//     "daos": no share can be opened without the key that sealed it. Absent, a
//     PKCS#8 backend in memory seals the shares.
//   - "daos" (*qrdbsdk.DAOFactory): the DAO factory of the frost.DatabaseName
//     database, which keeps the FROST state. It needs
//     "secret_backend_provider": the wrapping key of the backend in memory is
//     lost with the process, and the stored shares with it. Absent, the state
//     is kept in memory.
//   - "allow_plaintext_keys" (bool): When true, permits the internal PKCS#8
//     secret store to persist the FROST wrapping key without a password.
//     Defaults to false (fail-closed), the identical knob and default
//     newPKCS8KeyProvider exposes for the standalone "pkcs8" backend: set
//     true only when the storage medium is encrypted out of band (e.g. an
//     ephemeral, in-memory test backend). When false and no password is
//     configured, construction fails with pkcs8.ErrPlaintextKeyNotAllowed
//     rather than silently persisting the wrapping key in the clear. It has
//     no effect with "secret_backend_provider".
//
// A value of another type, a nil object, or a secret backend that does not fit
// the rules above fails with ErrInvalidBackendConfigValue, before a key is made.
func newFROSTKeyProvider(config map[string]interface{}) (types.KeyProvider, error) {
	cfg, err := frostFactoryConfig(config)
	if err != nil {
		return nil, err
	}
	return keyProvider(frost.NewBackend(cfg))
}

// frostFactoryConfig builds the FROST backend's configuration from the settings
// map newFROSTKeyProvider receives, and creates the key the secret shares are
// sealed under when it does not exist yet. The key comes after the checks here:
// a setting they refuse leaves nothing behind in the host's backend.
func frostFactoryConfig(config map[string]interface{}) (*frost.Config, error) {
	r := readSettings(config, BackendFROST)
	allowPlaintext := r.flag("allow_plaintext_keys")
	secretBackendName := r.text("secret_backend")
	secretBackend, hasSecretBackend := hostObject[types.SealingKeyProvider](r, "secret_backend_provider")
	daos, hasDAOs := hostObject[*qrdbsdk.DAOFactory](r, "daos")
	frostConfig := &frost.Config{
		DAOs:                daos,
		Algorithm:           types.FrostAlgorithm(r.text("algorithm")),
		DefaultThreshold:    r.count("default_threshold"),
		DefaultTotal:        r.count("default_total"),
		ParticipantID:       uint32(r.integer("participant_id", 0, math.MaxUint32)),
		EnableNonceTracking: true,
	}
	if r.err != nil {
		return nil, r.err
	}
	frostConfig.SetDefaults()

	if hasSecretBackend {
		if err := checkFROSTSecretBackend(secretBackendName, secretBackend); err != nil {
			return nil, err
		}
	} else {
		if secretBackendName != "" && secretBackendName != string(BackendPKCS8) {
			return nil, &errs.Detail{
				Err:    ErrInvalidBackendConfigValue,
				Detail: fmt.Sprintf("frost: secret_backend %q needs secret_backend_provider", secretBackendName),
			}
		}
		if hasDAOs {
			return nil, &errs.Detail{
				Err:    ErrInvalidBackendConfigValue,
				Detail: "frost: daos needs secret_backend_provider: the shares would outlive the key in memory that seals them",
			}
		}
		var err error
		if secretBackend, err = memorySecretBackend(allowPlaintext); err != nil {
			return nil, err
		}
		secretBackendName = string(BackendPKCS8)
		if config["participant_id"] == nil {
			frostConfig.ParticipantID = 1
		}
	}
	sealKeyAttrs, err := ensureFROSTSealKey(context.Background(), secretBackendName, secretBackend, daos)
	if err != nil {
		return nil, err
	}
	frostConfig.SecretBackend = secretBackend
	frostConfig.SecretSealKeyAttributes = sealKeyAttrs

	// Without a database the state is kept in memory and ends with the process.
	if !hasDAOs {
		frostConfig.DAOs = dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore())
	}
	return frostConfig, nil
}

// memorySecretBackend returns the PKCS#8 backend a standalone FROST backend
// seals its secret shares with. Persisting its wrapping key without a password
// is gated behind the same flag newPKCS8KeyProvider has (go-xkms#1237).
func memorySecretBackend(allowPlaintext bool) (types.SealingKeyProvider, error) {
	provider, err := pkcs8.NewBackend(&pkcs8.Config{
		KeyStorage:         storage.New(),
		AllowPlaintextKeys: allowPlaintext,
	})
	if err != nil {
		return nil, err
	}
	secretBackend, ok := provider.(types.SealingKeyProvider)
	if !ok {
		return nil, &frost.ConfigError{Field: "SecretBackend", Message: "PKCS#8 backend does not implement types.SealingKeyProvider"}
	}
	return secretBackend, nil
}

// checkFROSTSecretBackend refuses a provider that is not the backend name says:
// the name picks the kind of wrapping key, which another backend would make or
// look up in vain. A PKCS#8 backend reports the software type, so "software" and
// "pkcs8" each take both.
func checkFROSTSecretBackend(name string, provider types.SealingKeyProvider) error {
	want := types.BackendType(name)
	if BackendType(name) == BackendPKCS8 {
		want = types.BackendTypeSoftware
	}
	if got := provider.Type(); got != want {
		return &errs.Detail{
			Err:    ErrInvalidBackendConfigValue,
			Detail: fmt.Sprintf("frost: secret_backend %q does not name secret_backend_provider, a backend of type %q", name, got),
		}
	}
	return nil
}

// ensureFROSTSealKey creates, unless it exists, the key the backend called name
// seals FROST secret shares under, and returns the attributes that identify it.
// It gives what pkg/server's ensureFrostSecretSealKey gives for the same name:
// a TPM seals under its Platform SRK and needs no key, PKCS#11 and the cloud
// backends have a symmetric key, software and PKCS#8 derive theirs from an
// Ed25519 private key. An AWS KMS key is not made when daos, which may be nil,
// already holds shares: they were sealed under a key that exists.
func ensureFROSTSealKey(ctx context.Context, name string, provider types.SealingKeyProvider, daos *qrdbsdk.DAOFactory) (*types.KeyAttributes, error) {
	symmetric := func(id seal.StrategyID, storeType types.StoreType) (*types.KeyAttributes, error) {
		attrs := frost.SymmetricSecretSealKeyAttributes(storeType)
		return attrs, seal.EnsureSealKey(ctx, id, provider, attrs)
	}
	switch BackendType(name) {
	case BackendTPM2:
		tpm, ok := provider.(interface{ SRKAttributes() *types.KeyAttributes })
		if !ok {
			return nil, &errs.Detail{
				Err:    ErrInvalidBackendConfigValue,
				Detail: fmt.Sprintf("frost: secret_backend_provider must be a TPM 2.0 backend, got %T", provider),
			}
		}
		return frost.TPM2SecretSealKeyAttributes(tpm.SRKAttributes()), nil
	case BackendPKCS11:
		return symmetric(seal.StrategyPKCS11, types.StorePKCS11)
	case BackendAWSKMS:
		// The provider's own record of the key may be in memory only. The key
		// is made under its KMS alias and found again by it, so a restart
		// does not replace the key the stored shares are sealed under.
		attrs := frost.SymmetricSecretSealKeyAttributes(types.StoreAWSKMS)
		named := *attrs
		named.Custody = types.KeyCustodyModeExternal
		stored, err := hasFROSTKeys(ctx, daos, provider, attrs)
		if err != nil {
			return nil, err
		}
		if stored {
			return attrs, findFROSTSealKey(ctx, provider, &named)
		}
		return attrs, seal.EnsureSealKey(ctx, seal.StrategyAWSKMS, provider, &named)
	case BackendGCPKMS:
		return symmetric(seal.StrategyGCPKMS, types.StoreGCPKMS)
	case BackendAzureKV:
		return symmetric(seal.StrategyAzureKV, types.StoreAzureKV)
	case BackendVault:
		return symmetric(seal.StrategyVault, types.StoreVault)
	case BackendSoftware, BackendPKCS8:
		attrs := frost.AsymmetricSecretSealKeyAttributes(types.StoreSoftware)
		return attrs, seal.EnsurePrivateSealKey(ctx, provider, attrs)
	default:
		return nil, &errs.Detail{
			Err:    ErrInvalidBackendConfigValue,
			Detail: fmt.Sprintf("frost: secret_backend %q does not name a backend that seals FROST shares", name),
		}
	}
}

// hasFROSTKeys reports whether daos holds a FROST key. Without daos there is
// nothing stored.
func hasFROSTKeys(ctx context.Context, daos *qrdbsdk.DAOFactory, provider types.SealingKeyProvider, attrs *types.KeyAttributes) (bool, error) {
	if daos == nil {
		return false, nil
	}
	keyStore, err := frost.NewKeyStore(daos, provider, attrs)
	if err != nil {
		return false, err
	}
	keyIDs, err := keyStore.ListKeys(ctx)
	return len(keyIDs) > 0, err
}

// findFROSTSealKey finds the AWS KMS key the stored shares are sealed under, by
// the provider's record of it or by its alias. It never makes one: a second key
// opens none of the stored shares, and would take the alias of the first.
func findFROSTSealKey(ctx context.Context, provider types.SealingKeyProvider, attrs *types.KeyAttributes) error {
	keys, ok := provider.(types.SymmetricKeyProvider)
	if !ok {
		return &seal.ErrSealBackendUnavailable{Strategy: string(seal.StrategyAWSKMS), Purpose: "sealing"}
	}
	adopter, ok := provider.(types.KeyAdopter)
	if !ok {
		return &seal.ErrSealBackendUnavailable{Strategy: string(seal.StrategyAWSKMS), Purpose: "sealing key found again by its name"}
	}
	_, err := keys.GetSymmetricKey(ctx, attrs)
	if errors.Is(err, backend.ErrKeyNotFound) {
		if err = adopter.AdoptKey(ctx, attrs); err == nil {
			_, err = keys.GetSymmetricKey(ctx, attrs)
		}
	}
	if errors.Is(err, backend.ErrKeyNotFound) {
		return &errs.Wrapped{
			Msg: fmt.Sprintf("frost: the stored shares were sealed under a key that cannot be found by its alias alias/%s", attrs.CN),
			Err: err,
		}
	}
	return err
}
