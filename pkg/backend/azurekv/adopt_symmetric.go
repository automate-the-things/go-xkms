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

//go:build azurekv

package azurekv

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// cloudNameField is the metadata field that records the vault name of an
// adopted object. An adopted object keeps the name it had: lookups probe
// the owner-hash name, then this bare name (findKey, findSecret).
const cloudNameField = "cloud_name"

// adoptSymmetric is AdoptKey for symmetric attributes: a secret holding the
// key (GenerateSymmetricKey's form), else an oct key (CreateSecretKey's
// form), found by its bare name attrs.CN. It writes the owner tags on the
// object and the record, and never reads out, rewrites or copies the key
// material: the secret's value stays as it is, under its own name.
func (b *Backend) adoptSymmetric(ctx context.Context, attrs *types.KeyAttributes) error {
	if err := b.initSecretsClient(ctx); err != nil {
		return err
	}
	// The tenant already has an object of this CN under its owner-hash name.
	own := vaultName(attrs)
	if _, err := b.secretsClient.GetSecret(ctx, own, "", nil); err == nil {
		return &errs.Detail{Err: ErrKeyAlreadyExists, Detail: attrs.CN}
	} else if !isNotFound(err) {
		return &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to look up secret %q", own), Cause: err}
	}
	if found, err := b.adoptOwnName(ctx, attrs, nil); found || err != nil {
		return err
	}

	resp, err := b.secretsClient.GetSecret(ctx, attrs.CN, "", nil)
	if err != nil {
		if !isNotFound(err) {
			return &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to look up secret %q", attrs.CN), Cause: err}
		}
		return b.adoptOctKey(ctx, attrs)
	}
	finish := false
	if resp.Tags[managedTag] != nil || resp.Tags[ownerTag] != nil {
		unfinished, err := b.adoptionUnfinished(ctx, attrs, "secret", resp.Tags)
		if err != nil {
			return err
		}
		if !unfinished {
			return &errs.Detail{Err: ErrKeyTenantMismatch, Detail: fmt.Sprintf("secret %q is already owned", attrs.CN)}
		}
		finish = true
	}
	if resp.Attributes != nil && resp.Attributes.Enabled != nil && !*resp.Attributes.Enabled {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("secret %s is disabled", attrs.CN)}
	}
	if resp.Value == nil {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("secret %s has no value", attrs.CN)}
	}
	// Only the length is checked; the material itself is never kept here.
	raw, err := base64.StdEncoding.DecodeString(*resp.Value)
	if err != nil {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("secret %s is not a base64 key", attrs.CN)}
	}
	size := len(raw) * 8
	clear(raw)
	if want := attrs.SymmetricAlgorithm.KeySize(); want != 0 && size != want {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("secret %s holds a %d-bit key, want %d", attrs.CN, size, want)}
	}

	if !finish {
		tagger, ok := b.secretsClient.(secretTagUpdater)
		if !ok {
			return &errs.Detail{Err: backend.ErrNotSupported, Detail: "adopt: the Key Vault secrets client cannot update secret tags"}
		}
		version := ""
		if resp.ID != nil {
			version = resp.ID.Version()
		}
		if _, err := tagger.UpdateSecretProperties(ctx, attrs.CN, version, azsecrets.UpdateSecretPropertiesParameters{Tags: withOwnerTags(resp.Tags, attrs.TenantID)}, nil); err != nil {
			return &errs.Wrapped{Msg: "failed to tag the adopted secret", Err: err}
		}
	}
	metadata := map[string]interface{}{
		"cn":           attrs.CN,
		"algorithm":    string(attrs.SymmetricAlgorithm),
		"key_size":     size,
		"symmetric":    true,
		cloudNameField: attrs.CN,
	}
	return b.saveAdoptedRecord(ctx, attrs, metadata)
}

// adoptOwnName answers an adoption of a CN the tenant already has a key of,
// under its owner-hash name. found is false when it has none. A key whose
// rotation was interrupted before the owner tags were written is finished
// (finishUntaggedVersion); any other is ErrKeyAlreadyExists.
func (b *Backend) adoptOwnName(ctx context.Context, attrs *types.KeyAttributes, expected crypto.PublicKey) (found bool, err error) {
	name := vaultName(attrs)
	latest, err := b.client.GetKey(ctx, name, "", nil)
	found, err = vaultKeyFound(name, latest, err)
	if err != nil || !found {
		return false, err
	}
	done, err := b.finishUntaggedVersion(ctx, attrs, name, latest, expected)
	if err == nil && !done {
		err = &errs.Detail{Err: ErrKeyAlreadyExists, Detail: attrs.CN}
	}
	return true, err
}

// finishUntaggedVersion writes the owner tags on latest, the current version
// of the key name, when RotateKey made it and could not tag it. The proof is
// in the vault: the version the record names, an earlier one of the same key,
// carries the tags of attrs' tenant. The record only says which version to
// read. done is false, and nothing is written, when latest carries a tag of
// ours or no earlier version proves the owner (go-xkms#3292).
func (b *Backend) finishUntaggedVersion(ctx context.Context, attrs *types.KeyAttributes, name string, latest azkeys.GetKeyResponse, expected crypto.PublicKey) (done bool, err error) {
	if latest.Tags[managedTag] != nil || latest.Tags[ownerTag] != nil || isOctKey(latest.Key) != attrs.IsSymmetric() {
		return false, nil
	}
	version, err := parseKeyVersion(*latest.Key.KID)
	if err != nil {
		return false, err
	}
	data, err := b.getRecord(ctx, vaultName(attrs))
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return false, nil
	case err != nil:
		return false, &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to read the record of %q", attrs.CN), Cause: err}
	}
	var record struct {
		KeyID azkeys.ID `json:"key_id"`
	}
	if json.Unmarshal(data, &record) != nil {
		return false, nil
	}
	recorded, err := parseKeyVersion(record.KeyID)
	if err != nil || recorded == version {
		return false, nil
	}
	earlier, err := b.client.GetKey(ctx, name, recorded, nil)
	if found, err := vaultKeyFound(name, earlier, err); err != nil || !found {
		return false, err
	}
	if checkOwnerTags("key", name, earlier.Tags, attrs) != nil {
		return false, nil
	}
	if latest.Attributes != nil && latest.Attributes.Enabled != nil && !*latest.Attributes.Enabled {
		return false, &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s is disabled", attrs.CN)}
	}
	if expected != nil {
		pubKeyBytes, err := b.client.GetPublicKey(ctx, name, version)
		if err != nil {
			return false, &errs.Wrapped{Msg: "failed to get public key", Err: err}
		}
		publicKey, err := parsePublicKey(pubKeyBytes)
		if err != nil {
			return false, err
		}
		if !publicKeyMatches(publicKey, expected) {
			return false, &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s does not hold the expected public key", attrs.CN)}
		}
	}
	updater, err := b.keyTagUpdater("adopt")
	if err != nil {
		return false, err
	}
	if _, err := updater.UpdateKey(ctx, name, version, azkeys.UpdateKeyParameters{Tags: withOwnerTags(latest.Tags, attrs.TenantID)}, nil); err != nil {
		return false, &errs.Wrapped{Msg: "failed to tag the rotated key", Err: err}
	}
	b.untagged.Delete(rotationKey(attrs))
	return true, nil
}

// isOctKey reports whether key is a symmetric (oct) Key Vault key.
func isOctKey(key *azkeys.JSONWebKey) bool {
	return key != nil && key.Kty != nil && (*key.Kty == azkeys.KeyTypeOct || *key.Kty == azkeys.KeyTypeOctHSM)
}

// adoptOctKey adopts an oct (symmetric) Key Vault key of the bare name
// attrs.CN. With no such key it returns backend.ErrKeyNotFound.
func (b *Backend) adoptOctKey(ctx context.Context, attrs *types.KeyAttributes) error {
	resp, err := b.client.GetKey(ctx, attrs.CN, "", nil)
	found, err := vaultKeyFound(attrs.CN, resp, err)
	if err != nil {
		return err
	}
	if !found {
		return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
	}
	finish := false
	if resp.Tags[managedTag] != nil || resp.Tags[ownerTag] != nil {
		unfinished, err := b.adoptionUnfinished(ctx, attrs, "key", resp.Tags)
		if err != nil {
			return err
		}
		if !unfinished {
			return &errs.Detail{Err: ErrKeyTenantMismatch, Detail: fmt.Sprintf("key %q is already owned", attrs.CN)}
		}
		finish = true
	}
	if resp.Attributes != nil && resp.Attributes.Enabled != nil && !*resp.Attributes.Enabled {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s is disabled", attrs.CN)}
	}
	if !isOctKey(resp.Key) {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s is not a symmetric key", attrs.CN)}
	}
	// The size is checked when the service reports one.
	if want := attrs.SymmetricAlgorithm.KeySize(); want != 0 && resp.Attributes != nil && resp.Attributes.KeySize != nil && int(*resp.Attributes.KeySize) != want {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s is a %d-bit key, want %d", attrs.CN, *resp.Attributes.KeySize, want)}
	}
	if !finish {
		updater, err := b.keyTagUpdater("adopt")
		if err != nil {
			return err
		}
		version, err := parseKeyVersion(*resp.Key.KID)
		if err != nil {
			return err
		}
		if _, err := updater.UpdateKey(ctx, attrs.CN, version, azkeys.UpdateKeyParameters{Tags: withOwnerTags(resp.Tags, attrs.TenantID)}, nil); err != nil {
			return &errs.Wrapped{Msg: "failed to tag the adopted key", Err: err}
		}
	}
	metadata := map[string]interface{}{
		"key_id":       string(*resp.Key.KID),
		"key_type":     attrs.KeyType.String(),
		"cn":           attrs.CN,
		"symmetric":    true,
		cloudNameField: attrs.CN,
	}
	return b.saveAdoptedRecord(ctx, attrs, metadata)
}

// adoptionUnfinished reports whether an object that already carries owner
// tags is this tenant's adoption stopped after its tags were written: the
// tags name the requesting tenant, and the adopted record is missing or the
// bare pre-upgrade record is still beside it. The retry then finishes it
// (writes the record, drops the bare record). Any other owner, or a
// finished adoption, is not unfinished (go-xkms#3292).
func (b *Backend) adoptionUnfinished(ctx context.Context, attrs *types.KeyAttributes, kind string, tags map[string]*string) (bool, error) {
	if checkOwnerTags(kind, attrs.CN, tags, attrs) != nil {
		return false, nil
	}
	data, err := b.getRecord(ctx, vaultName(attrs))
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return true, nil
	case err != nil:
		return false, &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to read the record of %q", attrs.CN), Cause: err}
	}
	var record map[string]interface{}
	if json.Unmarshal(data, &record) != nil || record[cloudNameField] != attrs.CN {
		return false, nil
	}
	bare, err := b.getRecord(ctx, attrs.CN)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return false, nil
	case err != nil:
		return false, &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to read the pre-upgrade record of %q", attrs.CN), Cause: err}
	}
	var old map[string]interface{}
	if json.Unmarshal(bare, &old) == nil {
		_, bound := old[tenantBoundField]
		_, owned := old[tenantIDField]
		if bound || owned {
			return false, nil
		}
	}
	return true, nil
}

// saveAdoptedRecord binds metadata to attrs.TenantID and writes it as the
// record of attrs, at vaultName(attrs), where every record of the tenant's
// name lives.
func (b *Backend) saveAdoptedRecord(ctx context.Context, attrs *types.KeyAttributes, metadata map[string]interface{}) error {
	bindTenant(metadata, attrs.TenantID)
	data, err := json.Marshal(metadata)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}
	if err := storage.SaveKey(ctx, b.config.KeyStorage, vaultName(attrs), data); err != nil {
		return &errs.Wrapped{Msg: "failed to store metadata", Err: err}
	}
	return b.dropBareRecord(ctx, attrs)
}

// dropBareRecord removes the pre-upgrade record of an adopted object, the
// one stored under its bare CN with no owner: the adopted record replaces
// it, so the key lists once, under its owner, and is gone from the listing
// when it is deleted (go-xkms#3292). A bound record is never touched.
func (b *Backend) dropBareRecord(ctx context.Context, attrs *types.KeyAttributes) error {
	if vaultName(attrs) == attrs.CN {
		return nil
	}
	data, err := b.getRecord(ctx, attrs.CN)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return nil
	case err != nil:
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to read the pre-upgrade record of %q", attrs.CN), Cause: err}
	}
	var record map[string]interface{}
	if json.Unmarshal(data, &record) == nil {
		_, bound := record[tenantBoundField]
		_, owned := record[tenantIDField]
		if bound || owned {
			return nil
		}
	}
	if err := storage.DeleteKey(ctx, b.config.KeyStorage, attrs.CN); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to remove the pre-upgrade record of %q", attrs.CN), Cause: err}
	}
	return nil
}
