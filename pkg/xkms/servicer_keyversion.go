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
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"sort"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Compile-time check that XKMSService serves the key-version API.
var _ transport.KeyVersionServicer = (*XKMSService)(nil)

// ListKeyVersions lists a key's versions, oldest first, with each version's
// state and, for a version that still has key material, its public key. A
// key that was never rotated lists version 1 alone.
func (s *XKMSService) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	// The key's own status governs every version: Verify refuses all of a
	// revoked or disabled key's versions, so a verifier building its trust
	// set from this listing must see that status too.
	policy, err := s.loadPolicyRecord(ctx, k)
	if err != nil {
		return nil, err
	}

	resp := &transport.ListKeyVersionsResponse{
		KeyID:          k.keyID,
		Backend:        k.backendName,
		KeyStatus:      string(policy.EffectiveStatus()),
		CurrentVersion: k.record.Current,
		Versions:       make([]transport.KeyVersionInfo, 0, len(k.record.Versions)),
	}
	for _, v := range k.record.Versions {
		info := transport.KeyVersionInfo{
			Version:   v.Number,
			State:     string(v.State),
			Current:   v.Number == k.record.Current,
			CreatedAt: formatTPMTime(v.CreatedAt),
			CreatedBy: v.CreatedBy,
		}
		if attrs, ok := k.present[v.Number]; ok && v.State != keyversion.StateRetired {
			info.PublicKeyPEM = publicKeyPEMOf(ctx, k.backend, attrs)
			info.SignatureAlgorithm = signatureSchemeName(attrs.SignatureAlgorithm)
		}
		resp.Versions = append(resp.Versions, info)
	}
	return resp, nil
}

// signatureSchemeName returns the cryptographic agility name of a key's
// recorded signing scheme (types.SignatureAlgorithmName), or "" when the key
// records none and its signer takes the scheme per operation.
func signatureSchemeName(alg x509.SignatureAlgorithm) string {
	switch alg {
	case x509.UnknownSignatureAlgorithm:
		return ""
	case types.UnsupportedSignatureAlgorithm:
		return string(types.SigUnsupported)
	case x509.SHA256WithRSAPSS:
		return string(types.SigSHA256WithRSAPSS)
	case x509.SHA384WithRSAPSS:
		return string(types.SigSHA384WithRSAPSS)
	case x509.SHA512WithRSAPSS:
		return string(types.SigSHA512WithRSAPSS)
	}
	// Every other x509 name ("SHA256-RSA", "ECDSA-SHA384", "Ed25519") is
	// spelled as the agility name is.
	return alg.String()
}

// EnableKeyVersion enables a disabled version of a key, so operations may
// use it again. A retired version is refused with
// *keyversion.RetiredVersionError.
func (s *XKMSService) EnableKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	return s.setKeyVersionState(ctx, req, keyversion.StateEnabled)
}

// DisableKeyVersion disables a version of a key: no operation may use it
// until it is enabled again, and its key material is kept. The current
// version is refused with *keyversion.CurrentVersionError; rotate first.
func (s *XKMSService) DisableKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	return s.setKeyVersionState(ctx, req, keyversion.StateDisabled)
}

// setKeyVersionState sets the state of the version req names, recording the
// change when there is one.
func (s *XKMSService) setKeyVersionState(ctx context.Context, req *transport.KeyVersionRequest, state keyversion.State) (*transport.KeyVersionStateResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	var changed bool
	k, err := s.updateVersions(ctx, req.Backend, req.KeyID, func(k *versionedKey) (bool, error) {
		var err error
		changed, err = k.record.SetState(req.Version, state)
		return changed, err
	})
	if err != nil {
		return nil, err
	}
	return &transport.KeyVersionStateResponse{KeyID: k.keyID, Version: req.Version, State: string(state), Changed: changed}, nil
}

// RetireKeyVersion retires a version of a key: its backend key is deleted
// and the version can never be used or enabled again. The current version is
// refused with *keyversion.CurrentVersionError; rotate first.
func (s *XKMSService) RetireKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	// The retirement is stored first, with the compare-and-put of
	// updateVersions, and the key material goes only after that write
	// succeeded: a stale read or a live rotation claim fails the write
	// before anything is deleted, so the stored record never lists a
	// version whose key is gone (Codex round 5, #2225). Should the delete
	// then fail, the record already says retired, which no signer or
	// verifier uses; a retry of the retirement finds the leftover key and
	// finishes the delete.
	// The delete runs under the same key lock as the write, so a DeleteKey
	// and regeneration of this key ID cannot land between them.
	// Retirement deletes the version's material, so it is a deletion: the
	// key's deletion protection refuses it, and its deletion claim is taken
	// before the retirement is committed and held until the material is gone.
	finishing := false
	var claim *deletionClaim
	defer func() { claim.Release(ctx) }()
	k, err := s.updateVersionsThen(ctx, req.Backend, req.KeyID, func(k *versionedKey) (bool, error) {
		var err error
		if claim, err = s.refuseProtectedDeletion(ctx, k, req.Version); err != nil {
			return false, err
		}
		err = k.record.Retire(req.Version)
		if _, left := k.present[req.Version]; left && errors.As(err, new(*keyversion.RetiredVersionError)) {
			finishing = true
			return false, nil
		}
		return err == nil, err
	}, func(k *versionedKey) error {
		attrs, ok := k.present[req.Version]
		if !ok {
			return nil
		}
		if err := k.backend.DeleteKey(ctx, attrs); err != nil && !errors.Is(err, backend.ErrKeyNotFound) {
			return &ErrKeyOperation{Operation: "retire key version", KeyID: keyversion.Name(k.keyID, req.Version), Err: err}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &transport.KeyVersionStateResponse{KeyID: k.keyID, Version: req.Version, State: string(keyversion.StateRetired), Changed: !finishing}, nil
}

// EnableAllKeyVersions enables every disabled version of a key. Retired
// versions are not touched.
func (s *XKMSService) EnableAllKeyVersions(ctx context.Context, req *transport.AllKeyVersionsRequest) (*transport.AllKeyVersionsResponse, error) {
	return s.setAllKeyVersions(ctx, req, keyversion.StateEnabled)
}

// DisableAllKeyVersions disables every enabled version of a key except the
// current one, which sign and encrypt keep using.
func (s *XKMSService) DisableAllKeyVersions(ctx context.Context, req *transport.AllKeyVersionsRequest) (*transport.AllKeyVersionsResponse, error) {
	return s.setAllKeyVersions(ctx, req, keyversion.StateDisabled)
}

// setAllKeyVersions sets every version of the key req names that can take
// state to it.
func (s *XKMSService) setAllKeyVersions(ctx context.Context, req *transport.AllKeyVersionsRequest, state keyversion.State) (*transport.AllKeyVersionsResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	var changed []uint32
	k, err := s.updateVersions(ctx, req.Backend, req.KeyID, func(k *versionedKey) (bool, error) {
		changed = k.record.SetAll(state)
		return len(changed) > 0, nil
	})
	if err != nil {
		return nil, err
	}
	if changed == nil {
		changed = []uint32{}
	}
	return &transport.AllKeyVersionsResponse{KeyID: k.keyID, State: string(state), Versions: changed, Count: len(changed)}, nil
}

// updateVersions runs change on the record of the key keyID names, under
// the key's lock, and stores the record when change reports a change. The
// store is required, so a change the caller cannot persist is never
// reported as made.
func (s *XKMSService) updateVersions(ctx context.Context, backendName, keyID string, change func(*versionedKey) (bool, error)) (*versionedKey, error) {
	return s.updateVersionsThen(ctx, backendName, keyID, change, nil)
}

// updateVersionsThen is updateVersions with a step, then, run after the
// record write and still under the key lock (nil for none). The tenant is
// the caller's, from the ctx identity.
func (s *XKMSService) updateVersionsThen(ctx context.Context, backendName, keyID string, change func(*versionedKey) (bool, error), then func(*versionedKey) error) (*versionedKey, error) {
	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	return s.updateTenantVersionsThen(ctx, scopedTenant, backendName, keyID, change, then)
}

// updateTenantVersionsThen is updateVersionsThen for a key of tenant, named
// by the caller rather than read from the ctx identity: the rotation
// scheduler acts for no caller.
func (s *XKMSService) updateTenantVersionsThen(ctx context.Context, tenant, backendName, keyID string, change func(*versionedKey) (bool, error), then func(*versionedKey) error) (*versionedKey, error) {
	b, resolvedName, err := s.resolveTenantBackendWithName(backendName, tenant)
	if err != nil {
		return nil, err
	}
	k, err := s.resolveKey(ctx, b, resolvedName, keyID)
	if err != nil {
		return nil, err
	}
	store, err := s.requireVersionStore()
	if err != nil {
		return nil, err
	}

	unlock := store.Lock(k.tenant, resolvedName, keyID)
	defer unlock()
	if k, err = s.resolveKey(ctx, b, resolvedName, keyID); err != nil {
		return nil, err
	}
	// read is the record as read above (nil when none is stored), a copy,
	// as change edits k.record. The write goes through only while the
	// stored record is still the one read and no rotation holds a live
	// claim on it; otherwise it fails with a *keyversion.VersionConflictError,
	// so a stale read never drops a version recorded elsewhere and a
	// rotation's claim is never written past (Codex round 4, #2225).
	var read *keyversion.Record
	if k.stored {
		snapshot := *k.record
		snapshot.Versions = slices.Clone(k.record.Versions)
		read = &snapshot
	}

	changed, err := change(k)
	if err != nil {
		return nil, err
	}
	if changed {
		if err := store.CompareAndPut(ctx, k.tenant, "", read, k.record); err != nil {
			return nil, err
		}
	}
	if then != nil {
		if err := then(k); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// RotateScopeKeys rotates every key of a tenant -- in every backend, each
// key once however many versions it has -- and reports each key's result. A
// key that cannot be rotated is reported and the rest are still rotated.
//
// Keys a rotation would not serve are skipped, with the reason: keys another
// subsystem names exactly, so a new version would never be used (see
// pinnedKeyRules), and keys with a certificate, which would stay on the old
// version -- rotate those one at a time and re-issue the certificate.
//
// Every caller rotates its own tenant, a system caller the system tenant's
// own keys. Naming another tenant is refused with *TenantBindingError.
func (s *XKMSService) RotateScopeKeys(ctx context.Context, req *transport.RotateScopeKeysRequest) (*transport.RotateScopeKeysResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	tenant, err := ownTenant(ctx, "rotate scope keys", "")
	if err != nil {
		return nil, err
	}
	if _, err := s.requireVersionStore(); err != nil {
		return nil, err
	}
	tenant = recordTenant(tenant)

	resp := scopeRotation{&transport.RotateScopeKeysResponse{TenantID: keyversion.TenantSegment(tenant), Results: []transport.KeyRotationResult{}}}
	for _, name := range s.sortedBackendNames() {
		base, err := s.LookupBackend(name)
		if err != nil {
			return nil, err
		}
		b, err := ScopeBackendToTenant(base, tenant)
		if err != nil {
			return nil, err
		}
		keys, err := b.ListKeys(ctx)
		if err != nil {
			resp.add(transport.KeyRotationResult{Backend: name, State: transport.KeyRotationFailed, Error: err.Error()})
			continue
		}
		certified, err := certifiedKeys(ctx, b)
		if err != nil {
			resp.add(transport.KeyRotationResult{Backend: name, State: transport.KeyRotationFailed, Error: err.Error()})
			continue
		}
		for _, keyID := range tenantKeyIDs(keys, tenant) {
			resp.add(s.rotateScopeKey(ctx, b, name, keyID, certified))
		}
	}
	return resp.RotateScopeKeysResponse, nil
}

// rotateScopeKey rotates one key of RotateScopeKeys, or skips it with the
// reason when it is pinned by exact name or certified.
func (s *XKMSService) rotateScopeKey(ctx context.Context, b Backend, backendName, keyID string, certified map[string]struct{}) transport.KeyRotationResult {
	result := transport.KeyRotationResult{Backend: backendName, KeyID: keyID}
	if reason, pinned := pinnedKeyReason(b, keyID); pinned {
		result.State, result.Reason = transport.KeyRotationSkipped, reason
		return result
	}
	if _, ok := certified[keyID]; ok {
		result.State, result.Reason = transport.KeyRotationSkipped, SkipReasonCertificate
		return result
	}
	rotated, err := s.rotateKey(ctx, b, backendName, keyID, nil)
	if err != nil {
		result.State, result.Error = transport.KeyRotationFailed, err.Error()
		return result
	}
	result.State, result.KeyVersion = transport.KeyRotationRotated, rotated.version
	return result
}

// scopeRotation accumulates a RotateScopeKeysResponse, counting each result
// by its state.
type scopeRotation struct {
	*transport.RotateScopeKeysResponse
}

// add records result and counts it.
func (r scopeRotation) add(result transport.KeyRotationResult) {
	r.Results = append(r.Results, result)
	switch result.State {
	case transport.KeyRotationRotated:
		r.Rotated++
	case transport.KeyRotationSkipped:
		r.Skipped++
	default:
		r.Failed++
	}
}

// Reasons RotateScopeKeys skips a key.
const (
	// SkipReasonPIVSlot is a TPM2 PIV slot key ("piv-<slot>"): the slot
	// resolves its key by that exact name.
	SkipReasonPIVSlot = "a PIV slot key: the slot names it exactly, so a new version would never be used"

	// SkipReasonTPMSealedObject is a TPM2 sealed object Seal named
	// ("xkms-sealing-key-tpm2-<uuid>"): unseal names it exactly, and a
	// sealed object has no versions.
	SkipReasonTPMSealedObject = "a TPM2 sealed object: unseal names it exactly, so a new version would never be used"

	// SkipReasonBarrierSealKey is the barrier's seal wrapping key
	// (seal.SealKeyCN): the barrier and the platform store resolve it by
	// that exact name.
	SkipReasonBarrierSealKey = "the barrier's seal wrapping key: it is resolved by exact name, so a new version would never be used"

	// SkipReasonCertificate is a key with a certificate, which a rotation
	// would silently leave on the old version.
	SkipReasonCertificate = "has a certificate; re-issue after rotating it explicitly"
)

// pinnedKeyRule matches keys another subsystem names exactly.
type pinnedKeyRule struct {
	// tpm2Only restricts the rule to TPM2 backends.
	tpm2Only bool
	match    func(keyID string) bool
	reason   string
}

// pinnedKeyRules are the keys RotateScopeKeys never rotates: their owner
// resolves them by exact name rather than through the key's version record,
// so a new version would be created and never used.
var pinnedKeyRules = []pinnedKeyRule{
	{tpm2Only: true, match: isPIVSlotCN, reason: SkipReasonPIVSlot},
	{tpm2Only: true, match: func(keyID string) bool {
		return strings.HasPrefix(keyID, tpmSealedObjectPrefix)
	}, reason: SkipReasonTPMSealedObject},
	{match: func(keyID string) bool { return keyID == seal.SealKeyCN }, reason: SkipReasonBarrierSealKey},
}

// pinnedKeyReason reports whether keyID, a key of b, is pinned by exact name
// and why.
func pinnedKeyReason(b Backend, keyID string) (string, bool) {
	tpm2 := isTPM2Backend(b)
	for _, rule := range pinnedKeyRules {
		if (tpm2 || !rule.tpm2Only) && rule.match(keyID) {
			return rule.reason, true
		}
	}
	return "", false
}

// certifiedKeys returns the names of b's keys that have a certificate or a
// certificate chain.
// Certificates are stored under the key reference their caller gave -- the
// bare name or a "backend:type:algo:name" key ID -- whose last segment is
// the key's name.
func certifiedKeys(ctx context.Context, b Backend) (map[string]struct{}, error) {
	ids, err := b.ListCerts(ctx)
	if err != nil {
		return nil, err
	}
	// A chain is stored apart from the key's certificate and ListCerts
	// leaves it out, so a key whose certificate was saved only in a chain
	// (SaveCertificateChain) is found through the chains (#3383).
	if lister, ok := b.(certChainLister); ok {
		chains, err := lister.ListCertChains(ctx)
		if err != nil {
			return nil, err
		}
		ids = append(ids, chains...)
	}
	names := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		// A tenant's certificates are stored as "<tenant>/<key reference>"
		// and the system tenant's backend is unscoped, so its listing holds
		// every tenant's. A key reference never contains "/" (key names,
		// backends and tenant IDs refuse it), so an ID that does belongs to
		// another tenant and certifies none of b's keys; a scoped backend
		// lists its own tenant's IDs with the prefix removed (#3383).
		if strings.Contains(id, "/") {
			continue
		}
		name := id[strings.LastIndex(id, ":")+1:]
		names[keyversion.BaseKeyID(strings.TrimSpace(name))] = struct{}{}
	}
	return names, nil
}

// certChainLister is a Backend that lists its stored certificate chains,
// which ListCerts excludes.
type certChainLister interface {
	ListCertChains(ctx context.Context) ([]string, error)
}

// tenantKeyIDs returns the IDs of tenant's keys among keys, each once and
// sorted, folding every version's backend key into its key.
func tenantKeyIDs(keys []*types.KeyAttributes, tenant string) []string {
	seen := make(map[string]struct{})
	for _, attrs := range keys {
		if attrs == nil || !isServiceKey(attrs) || recordTenant(attrs.TenantID) != tenant {
			continue
		}
		seen[keyversion.BaseKeyID(attrs.CN)] = struct{}{}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// sortedBackendNames returns the names of the full-service backends, sorted.
func (s *XKMSService) sortedBackendNames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.backends))
	for name := range s.backends {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
