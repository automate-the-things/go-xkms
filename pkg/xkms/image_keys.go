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
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/imagekey"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// imageKeyPrefix prefixes an image key's name to form its key ID.
const imageKeyPrefix = "image-key-"

// imageKeyAlgorithm is the symmetric algorithm of every image key: a 256-bit
// AES key, which AES_256_KWP wraps under (SPEC image-key-wrap).
const imageKeyAlgorithm = types.SymmetricAES256GCM

// ErrImageKeyTenant refuses an image-key call that names a tenant other than
// the caller's own, or that comes from a caller with no tenant: an image key
// is a tenant key, used only by its tenant.
var ErrImageKeyTenant = errors.New("xkms: the image key's tenant is not the caller's tenant")

// ErrImageKeyKind refuses a key under an image key's key ID that is not an
// AES-256 key, so a key created there by another path never wraps a layer
// key.
var ErrImageKeyKind = errors.New("xkms: the key is not an AES-256 image key")

// ImageKeyID returns the key ID of the image key name. A name is 1-63 of
// a-z, 0-9 and single inner hyphens, as a board id is.
func ImageKeyID(name string) (string, error) {
	if len(name) > maxBoardIDLength || !boardIDPattern.MatchString(name) {
		return "", &ErrValidation{Sentinel: imagekey.ErrNoImageKey, Detail: "an image key name is 1-63 of a-z, 0-9 and single inner hyphens"}
	}
	return imageKeyPrefix + name, nil
}

// callerImageKeyTenant returns the caller's tenant when it is tenant, and
// refuses with ErrImageKeyTenant otherwise: a system caller, one with no
// identity, or one of another tenant.
func callerImageKeyTenant(ctx context.Context, tenant string) (string, error) {
	caller := scopedTenantIDFromContext(ctx)
	if caller == "" || tenant != caller {
		return "", ErrImageKeyTenant
	}
	return caller, nil
}

// CreateImageKey creates the caller's tenant image key name in backendName:
// a non-exportable AES-256 key whose policy record carries release, the
// condition an unwrap of a layer key wrapped under it is released on. The
// caller must be in a tenant; a key policy store must be wired, since the
// release condition lives in it.
func (s *XKMSService) CreateImageKey(ctx context.Context, backendName, name string, release *keypolicy.ReleaseCondition) error {
	if _, err := callerImageKeyTenant(ctx, scopedTenantIDFromContext(ctx)); err != nil {
		return err
	}
	if release == nil {
		return imagekey.ErrNoReleaseCondition
	}
	if err := release.Validate(); err != nil {
		return fmt.Errorf("create image key %q: %w", name, err)
	}
	keyID, err := ImageKeyID(name)
	if err != nil {
		return err
	}
	if _, err := s.requirePolicyStore(); err != nil {
		return fmt.Errorf("create image key %q: %w", name, err)
	}
	if _, err := s.GenerateKey(ctx, &transport.GenerateKeyRequest{
		KeyID:     keyID,
		Backend:   backendName,
		KeyType:   "secret",
		Algorithm: "aes-256-gcm",
	}); err != nil {
		return fmt.Errorf("create image key %q: %w", name, err)
	}
	k, err := s.resolveKeyIn(ctx, backendName, keyID)
	if err != nil {
		return fmt.Errorf("create image key %q: %w", name, err)
	}
	cond := cloneReleaseCondition(release)
	// Until the record holds the condition, the key has none and every
	// unwrap under it is refused: a failure here leaves it unusable, never
	// open.
	if _, err := s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, now time.Time) error {
		if rec.Policy == nil {
			rec.Policy = &keypolicy.Policy{Version: 1, UpdatedAt: now.Unix()}
		}
		rec.Policy.Release = cond
		return nil
	}); err != nil {
		return fmt.Errorf("record the release condition of image key %q: %w", name, err)
	}
	return nil
}

// RotateImageKey makes a new version of the caller's tenant image key name
// current and returns it. Layer keys wrapped under earlier versions still
// unwrap; imagekey.Service.Rewrap moves them to the new version without
// touching a layer.
func (s *XKMSService) RotateImageKey(ctx context.Context, backendName, name string) (uint32, error) {
	tenant, err := callerImageKeyTenant(ctx, scopedTenantIDFromContext(ctx))
	if err != nil {
		return 0, err
	}
	keyID, err := ImageKeyID(name)
	if err != nil {
		return 0, err
	}
	if _, _, err := s.resolveImageKey(ctx, backendName, tenant, keyID); err != nil {
		return 0, fmt.Errorf("rotate image key %q: %w", name, err)
	}
	resp, err := s.RotateKey(ctx, &transport.RotateKeyRequest{Backend: backendName, KeyID: keyID})
	if err != nil {
		return 0, fmt.Errorf("rotate image key %q: %w", name, err)
	}
	return resp.KeyVersion, nil
}

// cloneReleaseCondition copies c so the stored record shares no slice with
// the caller's.
func cloneReleaseCondition(c *keypolicy.ReleaseCondition) *keypolicy.ReleaseCondition {
	out := *c
	out.PlatformClasses = append([]string(nil), c.PlatformClasses...)
	out.ReferenceValues = append([]string(nil), c.ReferenceValues...)
	out.LaunchMeasurements = nil
	for _, m := range c.LaunchMeasurements {
		out.LaunchMeasurements = append(out.LaunchMeasurements, keypolicy.LaunchMeasurement{Name: m.Name, Digest: append([]byte(nil), m.Digest...)})
	}
	return &out
}

// resolveImageKey resolves the image key keyID among tenant's own keys in
// backendName, and refuses one that is not an AES-256 key.
func (s *XKMSService) resolveImageKey(ctx context.Context, backendName, tenant, keyID string) (*versionedKey, keyVersion, error) {
	k, err := s.resolveKeyInTenant(ctx, backendName, tenant, keyID)
	if errors.Is(err, ErrKeyNotFound) {
		return nil, keyVersion{}, fmt.Errorf("%w: %s", imagekey.ErrImageKeyNotFound, err)
	}
	if err != nil {
		return nil, keyVersion{}, err
	}
	cur, err := k.current()
	if err != nil {
		return nil, keyVersion{}, err
	}
	if !cur.attrs.IsSymmetric() || cur.attrs.SymmetricAlgorithm != imageKeyAlgorithm {
		return nil, keyVersion{}, ErrImageKeyKind
	}
	return k, cur, nil
}

// ImageKeys returns the image keys held in backendName as the store an
// imagekey.Service wraps and unwraps layer keys with. The image key never
// leaves the backend's process: a layer key is wrapped and unwrapped there,
// and only the wrapped form is returned by Wrap.
func (s *XKMSService) ImageKeys(backendName string) imagekey.Keys {
	return &backendImageKeys{svc: s, backend: backendName}
}

// backendImageKeys is imagekey.Keys over the service's key backends. Every
// call is confined to the caller's own tenant and admitted by the key's
// policy record, as any key use is.
type backendImageKeys struct {
	svc     *XKMSService
	backend string
}

var _ imagekey.Keys = (*backendImageKeys)(nil)

// resolve resolves name for the caller, who must be in tenant.
func (b *backendImageKeys) resolve(ctx context.Context, tenant, name string) (*versionedKey, error) {
	tenant, err := callerImageKeyTenant(ctx, tenant)
	if err != nil {
		return nil, err
	}
	keyID, err := ImageKeyID(name)
	if err != nil {
		return nil, err
	}
	k, _, err := b.svc.resolveImageKey(ctx, b.backend, tenant, keyID)
	return k, err
}

// Wrap wraps plaintext under the current version of the image key with alg.
func (b *backendImageKeys) Wrap(ctx context.Context, tenant, name string, alg types.KeyWrapAlgorithm, plaintext []byte) (int, []byte, error) {
	if alg != types.WrapAES256KWP {
		return 0, nil, fmt.Errorf("%w: %s", imagekey.ErrAlgorithmNotImplemented, alg)
	}
	k, err := b.resolve(ctx, tenant, name)
	if err != nil {
		return 0, nil, err
	}
	// An AES key wrap is a use of the key, not an AEAD invocation its
	// safety limit counts (see WrapKeyByID).
	if err := b.svc.admitKeyUse(ctx, k, keypolicy.OpWrapKey, false, uint64(len(plaintext))); err != nil {
		return 0, nil, err
	}
	cur, err := k.current()
	if err != nil {
		return 0, nil, err
	}
	wrapped, err := wrapKeyMaterial(ctx, k.backend, cur.attrs, string(alg), wrapParams{}, plaintext)
	if err != nil {
		return 0, nil, &ErrKeyOperation{Operation: "wrap layer key", KeyID: k.keyID, Err: err}
	}
	return int(cur.number), wrapped, nil
}

// Unwrap unwraps wrapped under version of the image key. The version must
// be enabled.
func (b *backendImageKeys) Unwrap(ctx context.Context, tenant, name string, version int, alg types.KeyWrapAlgorithm, wrapped []byte) ([]byte, error) {
	if alg != types.WrapAES256KWP {
		return nil, fmt.Errorf("%w: %s", imagekey.ErrAlgorithmNotImplemented, alg)
	}
	if version <= 0 || uint64(version) > uint64(^uint32(0)) {
		return nil, &KeyVersionMissingError{KeyID: name, Version: 0}
	}
	k, err := b.resolve(ctx, tenant, name)
	if err != nil {
		return nil, err
	}
	if err := b.svc.admitKey(ctx, k, keypolicy.OpUnwrapKey); err != nil {
		return nil, err
	}
	v, err := k.use(uint32(version))
	if err != nil {
		return nil, err
	}
	plaintext, err := unwrapKeyMaterial(ctx, k.backend, v.attrs, string(alg), wrapParams{}, wrapped)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "unwrap layer key", KeyID: k.keyID, Err: err}
	}
	return plaintext, nil
}

// Record returns the image key's policy record, whose release condition
// governs an unwrap. A key with no stored record has none, so every unwrap
// under it is refused.
func (b *backendImageKeys) Record(ctx context.Context, tenant, name string) (*keypolicy.Record, error) {
	k, err := b.resolve(ctx, tenant, name)
	if err != nil {
		return nil, err
	}
	rec, err := b.svc.loadPolicyRecord(ctx, k)
	if err != nil {
		return nil, fmt.Errorf("load the policy record of image key %q: %w", name, err)
	}
	return rec, nil
}
