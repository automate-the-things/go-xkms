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
	"time"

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
// that can resolve the barrier's seal key (SealKeyCN) from an existing, operator-managed key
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
//
//   - AWS KMS keeps its key identifier in an in-process metadata store that
//     starts empty each boot. When the backend reports an operator-configured
//     CMK (SealOperatorKeyProvider, backed by Config.KeyID) and keyAttrs names
//     the barrier's key (SealKeyCN), that key's real ID/ARN/alias -- never the
//     seal key's CN -- seeds the store so GetSymmetricKey resolves it below.
//     Otherwise nothing is seeded and the check-and-skip creates a new CMK
//     through GenerateSymmetricKey, which calls AWS KMS's CreateKey and
//     persists the ID AWS assigns it. A key of any other name, such as the one
//     FROST shares are sealed under, thus never becomes the operator's.
//
//   - Every backend then check-and-skips: GetSymmetricKey reuses an existing
//     key, and only a genuine not-found triggers GenerateSymmetricKey (first
//     init) -- UNLESS the operator configured a specific key for the barrier: a
//     not-found for an operator-named key is never papered over by silently provisioning a
//     different one, so it fails closed with ErrOperatorSealKeyNotFound.
//
//   - A key the backend reports to exist already is looked up again: one that
//     another process made meanwhile is used, and a stored entry whose key is
//     gone returns the error of that lookup.
//
//   - For AWS KMS, attributes in external custody (types.KeyCustodyModeExternal)
//     name a key that is found again by its alias when the provider holds no
//     record of it. Only an alias no key has makes a new one. An alias that AWS
//     KMS reports as taken may take seconds to become visible, so that lookup
//     is repeated for a short time. For every other strategy the custody of the
//     attributes changes nothing here.
//
// Nil keyAttrs return backend.ErrInvalidAttributes before anything else.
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
	if keyAttrs == nil {
		return backend.ErrInvalidAttributes
	}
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
	// GenerateSymmetricKey and creates one. So does a key under another name:
	// the operator's key is the barrier's, and seeding it would replace the
	// identifier that other key was created with.
	var operatorKeyID string
	if id == StrategyAWSKMS && keyAttrs.CN == SealKeyCN {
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

	if _, err := symProvider.GetSymmetricKey(ctx, keyAttrs); err == nil {
		return nil
	} else if !errors.Is(err, backend.ErrKeyNotFound) &&
		!errors.Is(err, backend.ErrKeyAlreadyExists) {
		return err
	} else if operatorKeyID != "" && errors.Is(err, backend.ErrKeyNotFound) {
		// The operator named a specific, already-existing key. A not-found
		// here means that key does not exist (never created, deleted, wrong
		// account/region) -- not "first init" -- so it must fail closed
		// rather than fall through and provision an unrelated replacement.
		return &ErrOperatorSealKeyNotFound{Strategy: string(id), KeyID: operatorKeyID, Err: err}
	}

	// An AWS KMS key in external custody can outlive its record: look for it
	// under its alias before a second one is made. No other strategy's
	// provider is known to find a symmetric key again by its name.
	var adopter types.KeyAdopter
	if id == StrategyAWSKMS && keyAttrs.Custody.IsExternal() {
		if adopter, ok = provider.(types.KeyAdopter); !ok {
			return &ErrSealBackendUnavailable{Strategy: string(id), Purpose: "sealing key found again by its name"}
		}
		if err := adopter.AdoptKey(ctx, keyAttrs); err == nil {
			_, err = symProvider.GetSymmetricKey(ctx, keyAttrs)
			return err
		} else if !errors.Is(err, backend.ErrKeyNotFound) {
			return err
		}
	}

	_, taken := symProvider.GenerateSymmetricKey(ctx, keyAttrs)
	if !errors.Is(taken, backend.ErrKeyAlreadyExists) {
		return taken
	}
	if adopter != nil {
		if err := adoptTakenKey(ctx, adopter, keyAttrs); errors.Is(err, backend.ErrKeyNotFound) {
			// taken can name a key the provider kept.
			return &errs.Joined{Lead: err, Cause: taken}
		} else if err != nil {
			return err
		}
	}
	// Another process made the key since the lookup above, or an entry is
	// stored whose key is gone. Only a second lookup tells them apart.
	_, err := symProvider.GetSymmetricKey(ctx, keyAttrs)
	return err
}

// The pauses between the lookups of adoptTakenKey: the first one, doubled
// after each lookup up to the last one, about 16 seconds in all.
const (
	firstAdoptPause = 250 * time.Millisecond
	lastAdoptPause  = 8 * time.Second
)

// adoptTakenKey adopts the key whose alias AWS KMS has just reported as taken.
// AWS KMS is eventually consistent: it documents that a new alias may not be
// visible to every call for some seconds. Not finding the alias here is
// therefore an expected answer, not a fault the repeated lookup would hide, and
// only backend.ErrKeyNotFound is asked again. Any other error returns at once,
// and so does the end of ctx.
func adoptTakenKey(ctx context.Context, adopter types.KeyAdopter, keyAttrs *types.KeyAttributes) error {
	for pause := firstAdoptPause; ; pause *= 2 {
		err := adopter.AdoptKey(ctx, keyAttrs)
		if !errors.Is(err, backend.ErrKeyNotFound) || pause > lastAdoptPause {
			return err
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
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
// reused on every later call, across restarts. Nil keyAttrs return
// backend.ErrInvalidAttributes.
func EnsurePrivateSealKey(
	ctx context.Context,
	provider types.KeyProvider,
	keyAttrs *types.KeyAttributes,
) error {
	if keyAttrs == nil {
		return backend.ErrInvalidAttributes
	}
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
		return nil, err
	}

	return NewCloudKMSStrategy(id, sealer, keyAttrs, nil), nil
}
