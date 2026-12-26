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

package seal

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// SealKeyCN is the canonical common name of the symmetric wrapping key that
// the barrier root key is sealed under by a hardware/cloud backend. The
// PKCS#11 and cloud KMS backends resolve their HSM/KMS-resident wrapping key
// by this CN, so a fixed, deterministic value keeps seal/unseal idempotent
// across restarts: the same key is resolved (or created on first init) on
// every boot.
const SealKeyCN = "xkms-barrier-seal"

// SealKeyAttributes builds the types.KeyAttributes that identify the
// symmetric wrapping key used to seal and unseal the barrier root key for
// the given store. SymmetricAlgorithm being non-empty is what makes the
// backend treat the request as a symmetric seal (the asymmetric path is
// rejected); KeyTypeEncryption marks the key's purpose.
func SealKeyAttributes(store types.StoreType) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:                 SealKeyCN,
		StoreType:          store,
		KeyType:            types.KeyTypeEncryption,
		KeyAlgorithm:       x509.UnknownPublicKeyAlgorithm,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
}

// SealLoginProvider is implemented by backends (PKCS#11) that require an
// explicit token login before symmetric-key operations succeed.
type SealLoginProvider interface {
	Login() error
}

// SealMetadataSaver is implemented by cloud-KMS backends (AWS KMS) whose
// in-process metadata store must be seeded with the operator's
// pre-provisioned key identifier before GetSymmetricKey can resolve it.
type SealMetadataSaver interface {
	Save(attrs *types.KeyAttributes, data []byte, extension types.FSExtension, overwrite bool) error
}

// SealOperatorKeyProvider is implemented by cloud-KMS backends (AWS KMS)
// that can resolve the seal key from an existing, operator-managed key
// configured out-of-band -- for AWS KMS, Config.KeyID -- instead of one
// EnsureSealKey creates itself. OperatorSealKeyID returns that key's ID,
// ARN, or alias verbatim, or "" when the operator configured none; it must
// never be derived from the seal key's CN (SealKeyCN), which is a fixed,
// backend-agnostic label, not an AWS-assigned or operator-assigned key
// identifier.
type SealOperatorKeyProvider interface {
	OperatorSealKeyID() string
}

// ErrSealBackendUnavailable indicates a hardware/cloud backend does not
// implement the interface (types.Sealer / types.SymmetricKeyProvider) a
// seal strategy requires.
type ErrSealBackendUnavailable struct {
	Strategy string
	Purpose  string
}

// Error returns the error message.
func (e *ErrSealBackendUnavailable) Error() string {
	if e.Purpose != "" {
		return fmt.Sprintf("backend %q not available for %s", e.Strategy, e.Purpose)
	}
	return fmt.Sprintf("backend %q not available", e.Strategy)
}

// ErrNotCloudSealStrategy indicates BuildCloudKMSStrategy was called with a
// strategy ID that is not one of the cloud KMS strategies it composes
// (StrategyAWSKMS, StrategyGCPKMS, StrategyAzureKV, StrategyVault).
type ErrNotCloudSealStrategy struct {
	Strategy string
}

// Error returns the error message.
func (e *ErrNotCloudSealStrategy) Error() string {
	return fmt.Sprintf("seal: %q is not a cloud KMS strategy", e.Strategy)
}

// ErrOperatorSealKeyNotFound indicates the operator configured an existing
// key (SealOperatorKeyProvider.OperatorSealKeyID, backed by Config.KeyID) for
// the named strategy, but the backend reports no such key exists. This is
// never treated as "no key yet": EnsureSealKey must not paper over an
// operator's typo or a since-deleted CMK by silently provisioning a
// different key in its place.
type ErrOperatorSealKeyNotFound struct {
	Strategy string
	KeyID    string
	Err      error
}

// Error returns the error message.
func (e *ErrOperatorSealKeyNotFound) Error() string {
	return fmt.Sprintf("seal: operator-configured %s seal key %q not found: %v", e.Strategy, e.KeyID, e.Err)
}

// Unwrap returns the underlying backend error (e.g. backend.ErrKeyNotFound),
// so errors.Is(err, backend.ErrKeyNotFound) still matches through this type.
func (e *ErrOperatorSealKeyNotFound) Unwrap() error {
	return e.Err
}

// ErrSealKeyNotAdopted indicates the seal key exists on the cloud backend
// but carries no go-xkms owner, as a seal key made before owner tags and
// labels does. EnsureSealKey never replaces it and provisions nothing; a
// system administrator adopts the existing key with AdoptKey, which keeps
// its name and material, so data sealed under it opens again.
type ErrSealKeyNotAdopted struct {
	Strategy string
	CN       string
	Err      error
}

// Error returns the error message.
func (e *ErrSealKeyNotAdopted) Error() string {
	return fmt.Sprintf("seal: %s seal key %q exists but is not adopted; a system administrator must adopt it with AdoptKey before the seal opens: %v",
		e.Strategy, e.CN, e.Err)
}

// Unwrap returns the backend error, so errors.Is(err,
// backend.ErrKeyNotAdopted) matches through this type.
func (e *ErrSealKeyNotAdopted) Unwrap() error {
	return e.Err
}

// IsCloudSealStrategy reports whether id is one of the cloud KMS strategies
// BuildCloudKMSStrategy composes (StrategyAWSKMS, StrategyGCPKMS,
// StrategyAzureKV, StrategyVault).
func IsCloudSealStrategy(id StrategyID) bool {
	switch id {
	case StrategyAWSKMS, StrategyGCPKMS, StrategyAzureKV, StrategyVault:
		return true
	default:
		return false
	}
}

// EnsureSealKey guarantees the symmetric wrapping key identified by keyAttrs
// is resolvable by provider so the sealer's SymmetricEncrypter can find it.
//
// It mirrors the provisioning recipe shared by every hardware/cloud seal
// strategy:
//
//   - PKCS#11 opens no session until Login(); this seeds it first.
//   - AWS KMS keeps its key identifier in an in-process metadata store that
//     starts empty each boot. When the backend reports an operator-configured
//     CMK (SealOperatorKeyProvider, backed by Config.KeyID), that key's real
//     ID/ARN/alias -- never the seal key's CN -- seeds the store so
//     GetSymmetricKey resolves it below. Without one, nothing is seeded and
//     the check-and-skip creates a new CMK through GenerateSymmetricKey,
//     which calls AWS KMS's CreateKey and persists the ID AWS assigns it.
//   - Every backend then check-and-skips: GetSymmetricKey reuses an existing
//     key, and only a genuine not-found triggers GenerateSymmetricKey (first
//     init) -- UNLESS the operator configured a specific key: a not-found for
//     an operator-named key is never papered over by silently provisioning a
//     different one, so it fails closed with ErrOperatorSealKeyNotFound.
//
// The operation is idempotent: an existing key is detected and reused
// unchanged, so previously-sealed data unseals after a restart, as long as
// the resolved key -- operator-configured or backend-persisted -- stays the
// same across restarts.
func EnsureSealKey(
	ctx context.Context,
	id StrategyID,
	provider types.KeyProvider,
	keyAttrs *types.KeyAttributes,
) error {
	symProvider, ok := provider.(types.SymmetricKeyProvider)
	if !ok {
		return &ErrSealBackendUnavailable{Strategy: string(id), Purpose: "symmetric sealing key"}
	}

	if loginProvider, ok := provider.(SealLoginProvider); ok {
		if err := loginProvider.Login(); err != nil {
			return err
		}
	}

	// AWS KMS keeps its key identifier in an in-process metadata store that
	// must be seeded with the operator's real CMK identifier before
	// GetSymmetricKey can resolve it. A backend with no operator-configured
	// key seeds nothing here, so the check-and-skip below falls through to
	// GenerateSymmetricKey and creates one.
	var operatorKeyID string
	if id == StrategyAWSKMS {
		if opProvider, ok := provider.(SealOperatorKeyProvider); ok {
			if operatorKeyID = opProvider.OperatorSealKeyID(); operatorKeyID != "" {
				saver, ok := provider.(SealMetadataSaver)
				if !ok {
					return &ErrSealBackendUnavailable{Strategy: string(id), Purpose: "operator-configured seal key metadata"}
				}
				metadata, err := json.Marshal(map[string]string{"key_id": operatorKeyID})
				if err != nil {
					return err
				}
				if err := saver.Save(keyAttrs, metadata, types.FSExtPrivateBlob, true); err != nil {
					return err
				}
			}
		}
	}

	_, err := symProvider.GetSymmetricKey(ctx, keyAttrs)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, backend.ErrKeyNotAdopted):
		// A seal key made before owner tags and labels exists without our
		// owner. It is never replaced: data sealed under it must stay
		// readable, so nothing is provisioned until it is adopted.
		return &ErrSealKeyNotAdopted{Strategy: string(id), CN: keyAttrs.CN, Err: err}
	case !errors.Is(err, backend.ErrKeyNotFound) &&
		!errors.Is(err, backend.ErrKeyAlreadyExists):
		return err
	case operatorKeyID != "" && errors.Is(err, backend.ErrKeyNotFound):
		// The operator named a specific, already-existing key. A not-found
		// here means that key does not exist (never created, deleted, wrong
		// account/region) -- not "first init" -- so it must fail closed
		// rather than fall through and provision an unrelated replacement.
		return &ErrOperatorSealKeyNotFound{Strategy: string(id), KeyID: operatorKeyID, Err: err}
	}

	_, err = symProvider.GenerateSymmetricKey(ctx, keyAttrs)
	switch {
	case errors.Is(err, backend.ErrKeyNotAdopted):
		return &ErrSealKeyNotAdopted{Strategy: string(id), CN: keyAttrs.CN, Err: err}
	case errors.Is(err, backend.ErrKeyAlreadyExists):
		// Something holds the name: a key another start-up made, or a
		// reservation an interrupted create left, or an object of another
		// kind. Only a usable symmetric key of the configured size is the
		// seal key (go-xkms#3292).
		return usableSealKey(ctx, id, symProvider, keyAttrs, err)
	case err != nil:
		return err
	}
	return nil
}

// errSealKeyUnresolved reports a seal key name that is taken by something
// other than a usable symmetric key of the configured size. It matches
// backend.ErrKeyAlreadyExists.
type errSealKeyUnresolved struct {
	strategy string
	cn       string
	reason   string
	err      error
}

func (e *errSealKeyUnresolved) Error() string {
	return fmt.Sprintf("seal: %s seal key %q exists but is not a usable seal key: %s: %v", e.strategy, e.cn, e.reason, e.err)
}

func (e *errSealKeyUnresolved) Unwrap() error { return e.err }

// usableSealKey re-reads the seal key after a create found its name taken,
// and succeeds only for a symmetric key of the configured size.
func usableSealKey(ctx context.Context, id StrategyID, provider types.SymmetricKeyProvider, keyAttrs *types.KeyAttributes, exists error) error {
	key, err := provider.GetSymmetricKey(ctx, keyAttrs)
	if err != nil {
		return &errSealKeyUnresolved{strategy: string(id), cn: keyAttrs.CN, reason: "it cannot be read as a symmetric key", err: errors.Join(exists, err)}
	}
	if key == nil {
		return &errSealKeyUnresolved{strategy: string(id), cn: keyAttrs.CN, reason: "no key was returned", err: exists}
	}
	if want := keyAttrs.SymmetricAlgorithm.KeySize(); want != 0 && key.KeySize() != want {
		return &errSealKeyUnresolved{strategy: string(id), cn: keyAttrs.CN, reason: fmt.Sprintf("it is %d bits, want %d", key.KeySize(), want), err: exists}
	}
	return nil
}

// EnsurePrivateSealKey guarantees the private key identified by keyAttrs
// exists on provider, generating it on first use and reusing it thereafter.
// It is the asymmetric counterpart to EnsureSealKey, for backends (software,
// PKCS#8) whose Sealer implementation seals by loading an existing private
// key through GetKey and deriving an AES-256-GCM key from it (HKDF), rather
// than by encrypting under a dedicated symmetric key: those backends have no
// types.SymmetricKeyProvider seal path for EnsureSealKey to provision, so
// callers needing a wrapping key on them (e.g. pkg/keyprovider/frost) use
// this instead.
//
// The check-and-skip is the same shape as EnsureSealKey's: GetKey reuses an
// existing key, and only a genuine not-found triggers GenerateKey -- so the
// operation is idempotent and a key generated on first use is found and
// reused on every later call, across restarts.
func EnsurePrivateSealKey(
	ctx context.Context,
	provider types.KeyProvider,
	keyAttrs *types.KeyAttributes,
) error {
	if _, err := provider.GetKey(ctx, keyAttrs); err == nil {
		return nil
	} else if !errors.Is(err, backend.ErrKeyNotFound) {
		return err
	}

	if _, err := provider.GenerateKey(ctx, keyAttrs); err != nil &&
		!errors.Is(err, backend.ErrKeyAlreadyExists) {
		return err
	}
	return nil
}

// BuildCloudKMSStrategy is the ONE composition path xkmsd and xkey both call
// to turn an already-constructed, already-configured cloud KMS backend
// (types.KeyProvider) into a seal.CloudKMSStrategy: it provisions the named
// symmetric wrapping key (creating it on first init, reusing it thereafter
// via EnsureSealKey) and wraps the backend's types.Sealer. id must be one of
// StrategyAWSKMS, StrategyGCPKMS, StrategyAzureKV, or StrategyVault; store is
// the matching types.StoreType (types.StoreAWSKMS, etc.).
//
// A seal key made before cloud keys carried their owner (EnsureSealKey's
// ErrSealKeyNotAdopted) is adopted here for the system tenant, because it is
// the seal key this node's own configuration names, and the barrier opens
// under it; EnsureSealKey itself never provisions over it (go-xkms#3292).
//
// Sharing this path keeps seal-key provisioning identical between xkmsd
// (pkg/server/seal_strategies.go) and xkey (which has no backend/provider
// registry of its own and constructs the backend directly from its own
// config), so a barrier initialized by one unseals under the other.
func BuildCloudKMSStrategy(
	ctx context.Context,
	id StrategyID,
	store types.StoreType,
	provider types.KeyProvider,
) (SealingStrategy, error) {
	if !IsCloudSealStrategy(id) {
		return nil, &ErrNotCloudSealStrategy{Strategy: string(id)}
	}

	sealer, ok := provider.(types.Sealer)
	if !ok {
		return nil, &ErrSealBackendUnavailable{Strategy: string(id), Purpose: "sealing"}
	}

	keyAttrs := SealKeyAttributes(store)
	if err := EnsureSealKey(ctx, id, provider, keyAttrs); err != nil {
		var notAdopted *ErrSealKeyNotAdopted
		if !errors.As(err, &notAdopted) {
			return nil, err
		}
		if err := adoptNodeSealKey(ctx, provider, keyAttrs, notAdopted); err != nil {
			return nil, err
		}
	}

	return NewCloudKMSStrategy(id, sealer, keyAttrs, nil), nil
}

// adoptNodeSealKey answers EnsureSealKey's ErrSealKeyNotAdopted (notAdopted)
// at start-up. A node upgraded from a release whose cloud keys carried no
// owner holds its seal key that way, and the root key is sealed under it.
// The seal key this node's own seal configuration names (keyAttrs, the
// system tenant's SealKeyCN) is adopted through types.KeyAdopter, keeping its
// name and material, and must then resolve; any other name, or a backend that
// cannot adopt, keeps notAdopted. Nothing is provisioned (go-xkms#3292).
func adoptNodeSealKey(ctx context.Context, provider types.KeyProvider, keyAttrs *types.KeyAttributes, notAdopted *ErrSealKeyNotAdopted) error {
	if keyAttrs.TenantID != "" || keyAttrs.CN != SealKeyCN || notAdopted.CN != keyAttrs.CN {
		return notAdopted
	}
	adopter, ok := provider.(types.KeyAdopter)
	if !ok {
		return notAdopted
	}
	if err := adopter.AdoptKey(ctx, keyAttrs, nil); err != nil {
		return &errs.Joined{Lead: notAdopted, Detail: "adopting the node's seal key at start-up failed", Cause: err}
	}
	symProvider, ok := provider.(types.SymmetricKeyProvider)
	if !ok {
		return notAdopted
	}
	if _, err := symProvider.GetSymmetricKey(ctx, keyAttrs); err != nil {
		return &errs.Joined{Lead: notAdopted, Detail: "the adopted seal key does not resolve", Cause: err}
	}
	return nil
}
