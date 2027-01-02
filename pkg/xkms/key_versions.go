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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The key-version model (docs/tpm-policies/architecture.md, "Key versions").
//
// A version is its own backend key: version 1 is the key as generated, under
// its own name K, and version n > 1 is the backend key "K--v<n>". The version
// record (pkg/keyversion) lists a key's versions and marks the current one.
// A key without a record is version 1, alone and enabled; GenerateKey writes
// no record, so a key that is never rotated costs nothing, and the first
// rotation writes the record.
//
// Every key operation resolves the key it names through resolveKey, which
// finds all the key's versions in one listing of the backend, and then picks
// the version the operation uses: the current one to sign, encrypt, derive,
// export or wrap; the caller's version, or a safe choice among the enabled
// ones, to verify, decrypt, unseal or unwrap (see trialVersions and
// singleVersion).

// ErrKeyVersionsNotConfigured is returned by the operations that change a
// key's versions when no version store is wired (SetKeyVersionStore). It
// matches ErrNotConfigured.
var ErrKeyVersionsNotConfigured = fmt.Errorf("%w: key version store", ErrNotConfigured)

// KeyVersionMissingError reports a version the key's record holds whose
// backend key is gone -- deleted outside xkms. It matches ErrKeyNotFound.
type KeyVersionMissingError struct {
	KeyID   string
	Version uint32
}

// Error implements the error interface.
func (e *KeyVersionMissingError) Error() string {
	return fmt.Sprintf("keystore: version %d of key %q has no backend key %q", e.Version, e.KeyID, keyversion.Name(e.KeyID, e.Version))
}

// Unwrap returns ErrKeyNotFound.
func (e *KeyVersionMissingError) Unwrap() error { return ErrKeyNotFound }

// KeyExistsError reports a key ID that is already in use in its tenant and
// backend: by a key of any algorithm, by a rotated key whose version 1 may
// have been retired while later versions remain, or by a key another call is
// creating now.
type KeyExistsError struct {
	KeyID string
}

// Error implements the error interface.
func (e *KeyExistsError) Error() string {
	return fmt.Sprintf("keystore: key %q already exists", e.KeyID)
}

// Unwrap reports backend.ErrKeyAlreadyExists, so a get-or-generate caller
// recognizes a lost generate race (go-xkms#1599).
func (e *KeyExistsError) Unwrap() error {
	return backend.ErrKeyAlreadyExists
}

// KeyRotationUnsupportedError reports a key whose algorithm the service
// cannot generate a new version of.
type KeyRotationUnsupportedError struct {
	KeyID  string
	Reason string
}

// Error implements the error interface.
func (e *KeyRotationUnsupportedError) Error() string {
	return fmt.Sprintf("keystore: key %q cannot be rotated: %s", e.KeyID, e.Reason)
}

// SetKeyVersionStore wires the store of key-version records. Without one,
// every key is its own version 1 and the operations that change versions
// return ErrKeyVersionsNotConfigured.
func (s *XKMSService) SetKeyVersionStore(store *keyversion.Store) { s.keyVersions.store(store) }

// KeyVersionStore returns the wired key-version store, or nil.
func (s *XKMSService) KeyVersionStore() *keyversion.Store { return s.keyVersions.load() }

// keyVersion is one version of a key and the attributes of its backend key.
type keyVersion struct {
	number uint32
	attrs  *types.KeyAttributes
}

// versionedKey is a key resolved within one backend view, with its record
// and the backend keys of its versions.
type versionedKey struct {
	// backend is the (tenant-scoped) backend view the key was resolved in.
	backend Backend

	// backendName is the registered name of the backend.
	backendName string

	// keyID is the key's ID, the backend name of version 1.
	keyID string

	// tenant is the key's tenant, "" for the system tenant.
	tenant string

	// record is the key's version record; the implicit one when stored is
	// false.
	record *keyversion.Record
	stored bool

	// present maps each version number to the attributes of the backend key
	// found for it, including any not in the record (see rotateKey).
	present map[uint32]*types.KeyAttributes

	// selector, when set, holds the type and algorithm a full Key ID
	// named: only backend keys it selects are versions of this key, and a
	// re-resolution (see admitKeyDecision) keeps it.
	selector *types.KeyAttributes

	// literal, when set, is the version a literal versioned storage ID
	// named (see bindLiteralShare); a re-resolution binds it again.
	literal uint32
}

// bindLiteralShare binds the admission of a use named by a literal
// versioned storage ID (such as a FROST share stored as "group--v2") to
// the backend key that ID names: a key with no managed version record has
// an implicit record listing version 1 only, so a version the listing holds
// is added to it as an enabled version. A managed record is left as it is:
// a version it does not list, or lists disabled, is refused.
func (k *versionedKey) bindLiteralShare(n uint32) {
	if n == 0 {
		return
	}
	k.literal = n
	if k.stored || k.record == nil {
		return
	}
	if _, ok := k.present[n]; !ok {
		return
	}
	if _, err := k.record.Version(n); err == nil {
		return
	}
	rec := *k.record
	rec.Versions = append(slices.Clone(rec.Versions), keyversion.Version{Number: n, State: keyversion.StateEnabled})
	k.record = &rec
}

// rebind replaces k with fresh, a re-resolution of the same key, keeping
// the literal version k was bound to.
func (k *versionedKey) rebind(fresh *versionedKey) {
	n := k.literal
	*k = *fresh
	k.bindLiteralShare(n)
}

// recordTenant normalizes a key's tenant ID for its version record: the
// system tenant, however spelled, is "".
func recordTenant(tenantID string) string {
	if qrdbsdk.IsSystemTenant(tenantID) {
		return ""
	}
	return tenantID
}

// isSecretKey reports whether attrs describes a symmetric key.
func isSecretKey(attrs *types.KeyAttributes) bool {
	return attrs.IsSymmetric() ||
		(attrs.KeyType == types.KeyTypeSecret && attrs.KeyAlgorithm == x509.UnknownPublicKeyAlgorithm && attrs.QuantumAttributes == nil)
}

// keyNameHolders returns the service's keys among keys (see isServiceKey),
// without the secret keys whose name a key pair of the same tenant has. A
// backend may hold both under one name; the key pair has the name, with every
// version of it, whatever order the backend lists them in.
//
// A full Key ID, which names the key's type and algorithm too, still reaches
// a secret key that has the key pair's own name, and one that selects both is
// refused as ambiguous (see versionsSelected). It does not reach a secret key
// named like a version of the key pair ("shared--v2" beside "shared"): the
// service creates no key by such a name, and reads it as version 2 of
// "shared", which it refuses unless the record of that name has a version 2.
// The backup's hardware key list fails on either secret key, as neither is
// in the service's listing under a name of its own.
func keyNameHolders(keys []*types.KeyAttributes) []*types.KeyAttributes {
	group := func(attrs *types.KeyAttributes) keyGroup {
		return keyGroup{tenant: recordTenant(attrs.TenantID), keyID: keyversion.BaseKeyID(attrs.CN)}
	}
	pairs := make(map[keyGroup]struct{})
	for _, attrs := range keys {
		if attrs != nil && !isSecretKey(attrs) {
			pairs[group(attrs)] = struct{}{}
		}
	}
	holders := make([]*types.KeyAttributes, 0, len(keys))
	for _, attrs := range keys {
		if attrs == nil || !isServiceKey(attrs) {
			continue
		}
		if _, taken := pairs[group(attrs)]; taken && isSecretKey(attrs) {
			continue
		}
		holders = append(holders, attrs)
	}
	return holders
}

// versionsIn collects the backend keys in keys that are versions of keyID
// and belong to tenant ("" is the system tenant). The same key ID can belong
// to more than one tenant on an unscoped view; only tenant's are kept. A key
// pair keeps the name from a secret key (see keyNameHolders).
func versionsIn(keys []*types.KeyAttributes, keyID, tenant string) map[uint32]*types.KeyAttributes {
	present := make(map[uint32]*types.KeyAttributes)
	for _, attrs := range keyNameHolders(keys) {
		if recordTenant(attrs.TenantID) != tenant {
			continue
		}
		n := uint32(1)
		if attrs.CN != keyID {
			base, version, ok := keyversion.Parse(attrs.CN)
			if !ok || base != keyID {
				continue
			}
			n = version
		}
		present[n] = attrs
	}
	return present
}

// versionsSelected is versionsIn over the keys sel selects (all when sel
// is nil). With a selector, two keys of the key's tenant for one version
// are ambiguous: the Key ID cannot say which is meant, so neither is used.
func versionsSelected(keys []*types.KeyAttributes, keyID, tenant string, sel *types.KeyAttributes) (map[uint32]*types.KeyAttributes, error) {
	if sel == nil {
		return versionsIn(keys, keyID, tenant), nil
	}
	selected := make([]*types.KeyAttributes, 0, len(keys))
	for _, attrs := range keys {
		if attrs != nil && isServiceKey(attrs) && selects(sel, attrs) {
			selected = append(selected, attrs)
		}
	}
	present := versionsIn(selected, keyID, tenant)
	seen := make(map[uint32]bool, len(present))
	for _, attrs := range selected {
		n := uint32(1)
		if attrs.CN != keyID {
			base, version, ok := keyversion.Parse(attrs.CN)
			if !ok || base != keyID {
				continue
			}
			n = version
		}
		if recordTenant(attrs.TenantID) != tenant {
			continue
		}
		if seen[n] {
			return nil, &AmbiguousKeyError{KeyID: keyID, Version: n}
		}
		seen[n] = true
	}
	return present, nil
}

// selects reports whether attrs is a key sel's type and algorithm name.
// A selector field left unset matches any key, and so does a field the
// backend's listing does not report: it cannot tell keys apart, and two
// keys it leaves alike are refused as ambiguous (see versionsSelected).
// partitionRootExact is the selector partition that matches the root
// partition only. types.PartitionRoot is the empty string, which a selector
// reads as "any partition" for KID callers that cannot name one; a caller
// that names its key's partition exactly, as a package seal does, selects
// the root partition with exactPartition.
const partitionRootExact types.Partition = "\x00root"

// exactPartition is the selector partition that matches p exactly, the
// root partition included.
func exactPartition(p types.Partition) types.Partition {
	if p == types.PartitionRoot {
		return partitionRootExact
	}
	return p
}

func selects(sel, attrs *types.KeyAttributes) bool {
	switch sel.Partition {
	case "":
		// A KID caller cannot name a partition: any partition matches.
	case partitionRootExact:
		if attrs.Partition != types.PartitionRoot {
			return false
		}
	default:
		if attrs.Partition != sel.Partition {
			return false
		}
	}
	if sel.KeyType != 0 && attrs.KeyType != 0 && attrs.KeyType != sel.KeyType {
		return false
	}
	if sel.KeyAlgorithm != x509.UnknownPublicKeyAlgorithm && attrs.KeyAlgorithm != x509.UnknownPublicKeyAlgorithm &&
		attrs.KeyAlgorithm != sel.KeyAlgorithm {
		return false
	}
	if sel.SymmetricAlgorithm != "" && attrs.SymmetricAlgorithm != "" && attrs.SymmetricAlgorithm != sel.SymmetricAlgorithm {
		return false
	}
	// A key the listing reports as the other family is never selected: a
	// symmetric selector refuses an asymmetric key of the same name, and an
	// asymmetric selector a symmetric one.
	if sel.SymmetricAlgorithm != "" && attrs.SymmetricAlgorithm == "" && attrs.KeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		return false
	}
	if sel.KeyAlgorithm != x509.UnknownPublicKeyAlgorithm && attrs.KeyAlgorithm == x509.UnknownPublicKeyAlgorithm && attrs.SymmetricAlgorithm != "" {
		return false
	}
	return true
}

// FindKeyAttributes returns the attributes of a backend key of keyID in b,
// or ErrKeyNotFound when the key has no version there: keyID's own backend
// key when it exists, else the highest version found. Every version of a key
// has the same algorithm and purpose, so a transport that only needs to know
// whether the key exists and what kind it is reads it from here. An incomplete
// listing is used as notListed says. A version
// name ("K--v2") is refused with *keyversion.ReservedKeyIDError: versions are
// reached through their key.
func FindKeyAttributes(ctx context.Context, b Backend, keyID string) (*types.KeyAttributes, error) {
	if _, _, ok := keyversion.Parse(keyID); ok {
		return nil, &keyversion.ReservedKeyIDError{KeyID: keyID}
	}
	keys, listErr := b.ListKeys(ctx)
	present := versionsIn(keys, keyID, viewTenant(b))
	var highest uint32
	for n := range present {
		highest = max(highest, n)
	}
	if highest == 0 {
		return nil, notListed(listErr)
	}
	if attrs, ok := present[1]; ok {
		return attrs, nil
	}
	return present[highest], nil
}

// resolveKey resolves keyID in b, the view of the backend registered as
// backendName, to its versions. The key is found when any of its versions
// has a backend key; its record is read from the version store, or is the
// implicit one when the key has none or no store is wired. A listing that
// could not read every key serves as notListed says, and fails the resolution
// when the record names a version it lacks.
func (s *XKMSService) resolveKey(ctx context.Context, b Backend, backendName, keyID string) (*versionedKey, error) {
	return s.resolveKeyOf(ctx, b, backendName, keyID, viewTenant(b))
}

// resolveKeyOf is resolveKey for the keys of tenant ("" is the system
// tenant) in b. A key a caller owns by convention rather than by name --
// its default sealing key -- is resolved this way, so an unscoped view
// never answers with another tenant's.
func (s *XKMSService) resolveKeyOf(ctx context.Context, b Backend, backendName, keyID, tenant string) (*versionedKey, error) {
	return s.resolveKeySelected(ctx, b, backendName, keyID, tenant, nil)
}

// resolveKeySelected is resolveKeyOf narrowed by sel, the type and
// algorithm a full Key ID names (nil for none): backend keys sel does not
// select are not versions of the key, and two keys sel cannot tell apart
// for one version are refused with an AmbiguousKeyError rather than
// resolved to either.
func (s *XKMSService) resolveKeySelected(ctx context.Context, b Backend, backendName, keyID, tenant string, sel *types.KeyAttributes) (*versionedKey, error) {
	// Every key operation a caller addresses by name resolves here, so a
	// reserved key is refused for all of them at once.
	if err := refuseReservedKey(keyID); err != nil {
		return nil, err
	}
	if _, _, ok := keyversion.Parse(keyID); ok {
		return nil, &keyversion.ReservedKeyIDError{KeyID: keyID}
	}
	keys, listErr := b.ListKeys(ctx)
	present, err := versionsSelected(keys, keyID, tenant, sel)
	if err != nil {
		return nil, err
	}
	if len(present) == 0 {
		return nil, notListed(listErr)
	}
	k := &versionedKey{
		backend:     b,
		backendName: backendName,
		keyID:       keyID,
		tenant:      tenant,
		present:     present,
		record:      keyversion.Implicit(keyID, backendName),
		selector:    sel,
	}
	if store := s.keyVersions.load(); store != nil {
		rec, found, err := store.Load(ctx, tenant, backendName, keyID)
		if err != nil {
			return nil, err
		}
		k.record, k.stored = rec, found
	}
	// A rotation creates the new version's backend key before it records the
	// version (see rotateKey), so a record loaded after the listing can name
	// a version that the listing, taken first, missed. A listing taken after
	// the record was loaded holds every version that record names.
	if k.listingMisses() {
		keys, listErr := b.ListKeys(ctx)
		if k.present, err = versionsSelected(keys, keyID, k.tenant, sel); err != nil {
			return nil, err
		}
		// The key was deleted between the two listings.
		if len(k.present) == 0 {
			return nil, notListed(listErr)
		}
		// The version may be the key the listing could not read.
		if listErr != nil && k.listingMisses() {
			return nil, listErr
		}
	}
	return k, nil
}

// listingMisses reports whether the record names a version, other than a
// retired one, for which the listing found no backend key.
func (k *versionedKey) listingMisses() bool {
	for _, v := range k.record.Versions {
		if _, ok := k.present[v.Number]; !ok && v.State != keyversion.StateRetired {
			return true
		}
	}
	return false
}

// resolveKeyIn resolves keyID in the view of backendName for tenantID. An
// empty backendName is the default backend.
func (s *XKMSService) resolveKeyIn(ctx context.Context, backendName, keyID string) (*versionedKey, error) {
	b, resolvedName, err := s.resolveTenantBackendWithName(backendName, scopedTenantIDFromContext(ctx))
	if err != nil {
		return nil, err
	}
	return s.resolveKey(ctx, b, resolvedName, keyID)
}

// resolveKeyInTenant resolves keyID among tenantID's own keys only, even on
// the system tenant's unscoped view of the backend.
func (s *XKMSService) resolveKeyInTenant(ctx context.Context, backendName, tenantID, keyID string) (*versionedKey, error) {
	b, resolvedName, err := s.resolveTenantBackendWithName(backendName, tenantID)
	if err != nil {
		return nil, err
	}
	only := recordTenant(tenantID)
	return s.resolveKeyOf(ctx, b, resolvedName, keyID, only)
}

// attrsOf returns the backend key of version n, which the record holds.
func (k *versionedKey) attrsOf(n uint32) (keyVersion, error) {
	attrs, ok := k.present[n]
	if !ok {
		return keyVersion{}, &KeyVersionMissingError{KeyID: k.keyID, Version: n}
	}
	return keyVersion{number: n, attrs: attrs}, nil
}

// current returns the current version, the one sign and encrypt use.
func (k *versionedKey) current() (keyVersion, error) {
	return k.attrsOf(k.record.Current)
}

// use returns version n when it is enabled, or the current version when n is
// zero.
func (k *versionedKey) use(n uint32) (keyVersion, error) {
	if n == 0 {
		return k.current()
	}
	if _, err := k.record.Usable(n); err != nil {
		return keyVersion{}, err
	}
	return k.attrsOf(n)
}

// trialVersions returns the versions to try, in order, for an input whose
// construction makes a wrong key fail: a signature, an AEAD ciphertext, an
// RSA-OAEP ciphertext. A requested version is the only one, and must be
// enabled; without one every enabled version is tried, newest first.
func (k *versionedKey) trialVersions(requested uint32) ([]keyVersion, error) {
	if requested != 0 {
		v, err := k.use(requested)
		if err != nil {
			return nil, err
		}
		return []keyVersion{v}, nil
	}
	enabled := k.record.Enabled()
	versions := make([]keyVersion, 0, len(enabled))
	for _, n := range enabled {
		v, err := k.attrsOf(n)
		if err != nil {
			return nil, err
		}
		versions = append(versions, v)
	}
	if len(versions) == 0 {
		return nil, &keyversion.VersionUnavailableError{KeyID: k.keyID, Version: k.record.Current, State: keyversion.StateDisabled}
	}
	return versions, nil
}

// singleVersion returns the one version to use for an input a wrong key does
// not reliably fail on -- AES-CBC and RSA PKCS#1 v1.5 ciphertext, where
// trying keys one after another decrypts to garbage or is a padding oracle.
// A requested version is used when enabled; without one the key must have
// exactly one enabled version, else *keyversion.KeyVersionRequiredError.
func (k *versionedKey) singleVersion(requested uint32) (keyVersion, error) {
	if requested != 0 {
		return k.use(requested)
	}
	enabled := k.record.Enabled()
	if len(enabled) != 1 {
		return keyVersion{}, &keyversion.KeyVersionRequiredError{KeyID: k.keyID, Enabled: enabled}
	}
	return k.attrsOf(enabled[0])
}

// selectVersions returns the versions to try for an input: all enabled ones
// (trialVersions) when trial is true, else the single safe one.
func (k *versionedKey) selectVersions(requested uint32, trial bool) ([]keyVersion, error) {
	if trial {
		return k.trialVersions(requested)
	}
	v, err := k.singleVersion(requested)
	if err != nil {
		return nil, err
	}
	return []keyVersion{v}, nil
}

// representative returns the attributes of any present version, for the
// properties every version shares (algorithm, purpose, symmetry).
func (k *versionedKey) representative() *types.KeyAttributes {
	if v, err := k.current(); err == nil {
		return v.attrs
	}
	var highest uint32
	for n := range k.present {
		highest = max(highest, n)
	}
	return k.present[highest]
}

// firstSuccess runs op on each version in order and returns the first
// success and its version. When every version fails it returns the first
// version's error, so the error a caller sees is the one the newest (or
// requested) version produced.
func firstSuccess[R any](versions []keyVersion, op func(keyVersion) (R, error)) (R, uint32, error) {
	var firstErr error
	for _, v := range versions {
		r, err := op(v)
		if err == nil {
			return r, v.number, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	var zero R
	return zero, 0, firstErr
}

// callerSubject returns the subject of ctx's identity, recorded as a new
// version's creator, or "" without one.
func callerSubject(ctx context.Context) string {
	if identity := auth.GetIdentity(ctx); identity != nil {
		return identity.Subject
	}
	return ""
}

// requireVersionStore returns the version store, or
// ErrKeyVersionsNotConfigured.
func (s *XKMSService) requireVersionStore() (*keyversion.Store, error) {
	store := s.keyVersions.load()
	if store == nil {
		return nil, ErrKeyVersionsNotConfigured
	}
	return store, nil
}

// refuseRotatedKeyID refuses to create keyID in the backend registered as
// backendName for tenant when the key was rotated: its version record exists,
// and a new key would take over the rotated key's name -- its version 1 may
// have been retired, leaving the name free in the backend. A record of an
// unrotated key does not refuse the name here: it may be the claim of a
// creation that died, which holdKeyName takes over once it has expired.
// A reserved name is refused too, so no caller can create it ahead of the
// node and have the node adopt that key.
func (s *XKMSService) refuseRotatedKeyID(ctx context.Context, tenant, backendName, keyID string) error {
	if err := refuseReservedKey(keyID); err != nil {
		return err
	}
	store := s.keyVersions.load()
	if store == nil {
		return nil
	}
	rec, found, err := store.Load(ctx, recordTenant(tenant), backendName, keyID)
	if err != nil {
		return err
	}
	if found && (rec.Current > 1 || len(rec.Versions) > 1) {
		return &KeyExistsError{KeyID: keyID}
	}
	return nil
}

// holdKeyName holds the name keyID in b, the view of the backend registered
// as backendName, for a key the caller is about to create, and refuses a name
// in use with a *KeyExistsError. A key's name is unique in its tenant and
// backend whatever the key's algorithm, while a backend compares the whole
// identity of a key, so the name is looked up here (go-xkms#1927). A listing
// that fails without showing the name fails the call: the name may be in use.
//
// Until release is called, no other creation of the name, and no rotation or
// deletion under it, runs in this process or, with a version store, in
// another. A name another process holds is refused as in use. The hold is a
// version claim, so the one of a process that died expires after
// keyversion.ClaimTTL, and the record it left does not keep the name. The
// caller releases the hold when the key is created or has failed; no version
// record stays behind. The hold is taken before the policy lock.
func (s *XKMSService) holdKeyName(ctx context.Context, b Backend, backendName, keyID string) (release func(), err error) {
	tenant := viewTenant(b)
	// Refused here without waiting for the version lock, which a deletion
	// holds until the key's material is gone.
	if err := s.refuseRotatedKeyID(ctx, tenant, backendName, keyID); err != nil {
		return nil, err
	}
	claim := &versionClaim{}
	if s.keyVersions.load() == nil {
		claim.unlock = s.keyNames.lock(keyNameID{tenant: tenant, backend: backendName, keyID: keyID})
	} else if claim, err = s.claimVersions(ctx, tenant, backendName, keyID); err != nil {
		if errors.Is(err, keyversion.ErrVersionConflict) {
			return nil, &KeyExistsError{KeyID: keyID}
		}
		return nil, err
	}
	release = func() {
		// The creation has ended whatever follows; a claim left behind expires.
		if err := claim.Release(ctx, false); err != nil {
			slog.Warn("key creation: name not released",
				"backend", backendName, "key_id", keyID, "error", err)
		}
	}
	// Listed under the hold, so a key created before it was taken is seen.
	keys, listErr := b.ListKeys(ctx)
	switch {
	case claim.current > 1 || len(versionsIn(keys, keyID, tenant)) > 0:
		err = &KeyExistsError{KeyID: keyID}
	case listErr != nil:
		err = listErr
	}
	if err != nil {
		release()
		return nil, err
	}
	// No key has the name, so a record found under it was left behind: it
	// goes with the claim, as one the claim stored does.
	claim.implicit = true
	return release, nil
}

// keyNameID names a key in its tenant ("" is the system tenant) and backend.
type keyNameID struct {
	tenant, backend, keyID string
}

// keyNameLocks holds names in this process for a service without a version
// store, whose locks do it otherwise (keyversion.Store.Lock). A name's lock
// is kept only while a caller holds or waits for it.
type keyNameLocks struct {
	mu    sync.Mutex
	names map[keyNameID]*keyNameLock
}

// keyNameLock is one name's lock; refs counts its holder and its waiters.
type keyNameLock struct {
	mu   sync.Mutex
	refs int
}

// lock acquires the lock of name and returns the function that releases it.
func (l *keyNameLocks) lock(name keyNameID) (unlock func()) {
	l.mu.Lock()
	if l.names == nil {
		l.names = make(map[keyNameID]*keyNameLock)
	}
	held := l.names[name]
	if held == nil {
		held = &keyNameLock{}
		l.names[name] = held
	}
	held.refs++
	l.mu.Unlock()
	held.mu.Lock()
	return func() {
		held.mu.Unlock()
		l.mu.Lock()
		defer l.mu.Unlock()
		if held.refs--; held.refs == 0 {
			delete(l.names, name)
		}
	}
}

// rotation is the outcome of creating a key's next version.
type rotation struct {
	version uint32
	attrs   *types.KeyAttributes
	key     crypto.PrivateKey
}

// rotateCondition is a condition rotateKey checks while it holds the key's
// claim; an error refuses the rotation.
type rotateCondition func(ctx context.Context, k *versionedKey) error

// claimReleaseTimeout bounds the release of a rotation's claim, which runs
// detached from the request's cancellation.
const claimReleaseTimeout = 30 * time.Second

// versionClaim is the version lock and the version claim of one key, held by
// an operation that is not a rotation while no rotation of the key, in any
// process, may record a version (claimVersions). The zero claim, of a service
// without a version store, holds nothing; one with only unlock set holds a
// name in this process (holdKeyName).
type versionClaim struct {
	store                      *keyversion.Store
	tenant, backendName, keyID string
	token                      string
	unlock                     func()
	// implicit reports that the key had no version record: the claim
	// stored one, which goes with the claim.
	implicit bool
	// current is the key's current version when the claim was taken.
	current uint32
}

// claimVersions takes the version lock of the key keyID, then its version
// claim. A rotation in flight in another process holds the claim, and then a
// *keyversion.VersionConflictError is returned. The version lock comes before
// the policy lock.
func (s *XKMSService) claimVersions(ctx context.Context, tenant, backendName, keyID string) (*versionClaim, error) {
	store := s.keyVersions.load()
	if store == nil {
		return &versionClaim{}, nil
	}
	unlock := store.Lock(tenant, backendName, keyID)
	rec, found, err := store.Load(ctx, tenant, backendName, keyID)
	if err != nil {
		unlock()
		return nil, err
	}
	var expected *keyversion.Record
	if found {
		expected = rec
	}
	token, _, err := store.Claim(ctx, tenant, backendName, keyID, expected)
	if err != nil {
		unlock()
		return nil, err
	}
	return &versionClaim{
		store: store, tenant: tenant, backendName: backendName, keyID: keyID,
		token: token, unlock: unlock, implicit: !found, current: max(rec.Current, 1),
	}, nil
}

// currentVersionIn is the current version the version record of k holds, 1 for
// a key without one or a service without a version store.
func (s *XKMSService) currentVersionIn(ctx context.Context, k *versionedKey) (uint32, error) {
	store := s.keyVersions.load()
	if store == nil {
		return 1, nil
	}
	rec, _, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
	if err != nil {
		return 0, err
	}
	return max(rec.Current, 1), nil
}

// Release gives the claim and the lock up, under a bounded context detached
// from the cancellation of ctx. The version record is deleted when the claim
// stored it, or when gone reports that the key's last material is gone: a
// record left behind refuses a new key under the same ID (refuseRotatedKeyID).
// Nothing else writes the record while the claim is held. A claim held past
// keyversion.ClaimTTL can be taken over: a record that then names another
// current version is the one of a committed rotation, and it is kept.
func (c *versionClaim) Release(ctx context.Context, gone bool) error {
	if c.unlock != nil {
		defer c.unlock()
	}
	if c.store == nil {
		return nil
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), claimReleaseTimeout)
	defer cancel()
	if gone || c.implicit {
		rec, _, err := c.store.Load(rctx, c.tenant, c.backendName, c.keyID)
		if err != nil {
			return err
		}
		if max(rec.Current, 1) != c.current {
			return nil
		}
		return c.store.Delete(rctx, c.tenant, c.backendName, c.keyID)
	}
	return c.store.Release(rctx, c.tenant, c.backendName, c.keyID, c.token)
}

// rotateKey creates the next version of keyID in b, the view of the backend
// registered as backendName, and makes it current. The new version is a new
// backend key "K--v<n>" with the current version's algorithm and attributes
// -- for TPM2, the same tenant scope and TPM policy -- so a rotation never
// touches an existing version's key material.
//
// when, if not nil, is checked once the rotation holds the key's claim, with
// the key as read under the claim: an error from it stops the rotation, which
// then creates no version and releases the claim. No other rotation of the
// key, in any process, can record a version while when runs, so a decision
// it makes from the stored records still holds when the version is created.
func (s *XKMSService) rotateKey(ctx context.Context, b Backend, backendName, keyID string, when rotateCondition) (*rotation, error) {
	return s.rotateKeyAt(ctx, b, backendName, keyID, when, nil, time.Time{})
}

// errKeyGoneBeforeRotation is ErrKeyNotFound for a key that existed when its
// rotation was asked for and was deleted before the rotation held its claim.
var errKeyGoneBeforeRotation = fmt.Errorf("%w: deleted before its rotation", ErrKeyNotFound)

// goneBeforeRotation returns errKeyGoneBeforeRotation for the error of
// resolving a key that is gone, and any other error as it is.
func goneBeforeRotation(err error) error {
	if errors.Is(err, ErrKeyNotFound) {
		return errKeyGoneBeforeRotation
	}
	return err
}

// refuseRotation refuses to rotate k while its policy record is not enabled --
// a key pending deletion, revoked or disabled keeps the versions it has,
// whichever entry point asks -- or carries a whole-key deletion that has not
// settled, whose material may be partly gone (deletionUnresolved).
func (s *XKMSService) refuseRotation(ctx context.Context, k *versionedKey) error {
	rec, err := s.loadPolicyRecord(ctx, k)
	if err != nil {
		return err
	}
	if status := rec.EffectiveStatus(); status != keypolicy.StatusEnabled {
		return &keypolicy.KeyUnavailableError{KeyID: k.keyID, Status: status}
	}
	if deletionUnresolved(rec) {
		return ErrKeyDeletionInProgress
	}
	return nil
}

// rotateAmend changes the version record a rotation commits, once the new
// version next is in it; an error refuses the rotation.
type rotateAmend func(rec *keyversion.Record, next uint32) error

// rotateKeyAt is rotateKey, and applies amend, if not nil, to the record it
// commits after adding the new version: the change is written in the same
// guarded write as the version, so either both are committed or neither is,
// and no other rotation can come between them.
//
// The new version is recorded as created at the process clock or notBefore,
// whichever is later. A scheduled rotation passes the host's tick, so the
// next deadline its reconciliation sets from the creation time is past the
// tick that judged the key due: the same tick, repeated, finds it not due
// even when it runs ahead of the process clock.
func (s *XKMSService) rotateKeyAt(ctx context.Context, b Backend, backendName, keyID string, when rotateCondition, amend rotateAmend, notBefore time.Time) (*rotation, error) {
	k, err := s.resolveKey(ctx, b, backendName, keyID)
	if err != nil {
		return nil, err
	}
	store, err := s.requireVersionStore()
	if err != nil {
		return nil, err
	}
	// Refused here without waiting for the lock, which a deletion holds
	// until the key's material is gone.
	if err := s.refuseRotation(ctx, k); err != nil {
		return nil, err
	}

	// The record is read again under the key's lock, so two rotations of
	// one key never create the same version.
	unlock := store.Lock(k.tenant, backendName, keyID)
	defer unlock()
	if k, err = s.resolveKey(ctx, b, backendName, keyID); err != nil {
		return nil, goneBeforeRotation(err)
	}
	if err := s.refuseRotation(ctx, k); err != nil {
		return nil, err
	}
	if _, err := k.current(); err != nil {
		return nil, err
	}
	// read is the record as read above (nil when none is stored), the
	// expected value of the claim and of the write below; it is a copy, as
	// k.record changes below.
	var read *keyversion.Record
	if k.stored {
		snapshot := *k.record
		snapshot.Versions = slices.Clone(k.record.Versions)
		read = &snapshot
	}

	// The key lock serializes rotations in this process only. The claim
	// makes this rotation the only one, in any process, that creates,
	// removes or records the backend key under the next version's name
	// until it records that version or releases the claim; it is taken only
	// while the stored record is still the one read, so a rotation elsewhere
	// fails with a *keyversion.VersionConflictError instead.
	//
	// The claim reserves the version number to create (next): the record's
	// next version, or a higher one when a rotation whose claim expired or
	// was released reserved that number. A rotation that stalls past
	// ClaimTTL and resumes therefore only removes or creates the key under
	// its own reserved name, never under the name of the rotation that took
	// its claim over, and fails to record it (Codex finding 2, #2218).
	tenant := k.tenant
	token, next, err := store.Claim(ctx, tenant, backendName, keyID, read)
	if err != nil {
		return nil, err
	}
	name := keyversion.Name(keyID, next)
	// The claim is released even when the request's context is cancelled
	// or past its deadline, under a bounded context of its own; otherwise
	// it would refuse every rotation of the key until ClaimTTL.
	release := func(err error) error {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), claimReleaseTimeout)
		defer cancel()
		if read == nil && errors.Is(err, errKeyGoneBeforeRotation) {
			// The record is the one the claim stored; left behind, it
			// would refuse a new key under this ID.
			return errors.Join(err, store.Delete(rctx, tenant, backendName, keyID))
		}
		return errors.Join(err, store.Release(rctx, tenant, backendName, keyID, token))
	}
	// Read again under the claim: a deletion elsewhere may have started, or
	// have removed the key and its records, since the key was read above.
	// None can start now, as a deletion takes this claim first
	// (guardedDelete).
	if k, err = s.resolveKey(ctx, b, backendName, keyID); err != nil {
		return nil, release(goneBeforeRotation(err))
	}
	if err := s.refuseRotation(ctx, k); err != nil {
		return nil, release(err)
	}
	cur, err := k.current()
	if err != nil {
		return nil, release(err)
	}
	if when != nil {
		if err := when(ctx, k); err != nil {
			return nil, release(err)
		}
	}

	// A backend key under the next version's name that the record does not
	// hold was left by a rotation interrupted between creating the key and
	// recording it. It was never current, so nothing was ever signed or
	// encrypted with it; it is removed so the name can be created again. No
	// other rotation can record that version while this one holds the claim.
	//
	// When this claim took over an expired or released one, the numbers
	// that claim (and any it took over) reserved lie below next; a rotator
	// that crashed after creating its key left it there, in no record, so
	// RetireKeyVersion never reaches it. Those versions are reclaimed too
	// (Codex round 3, #2225). The record cannot change while the claim is
	// held, so a recorded version is never removed. A key already gone -- a
	// stalled rotator removing its own orphan -- is not an error.
	numbers := make([]uint32, 0, len(k.present))
	for n := range k.present {
		numbers = append(numbers, n)
	}
	reclaim := k.record.Abandoned(numbers, next)
	if _, ok := k.present[next]; ok {
		reclaim = append(reclaim, next)
	}
	for _, n := range reclaim {
		if err := b.DeleteKey(ctx, k.present[n]); err != nil && !errors.Is(err, backend.ErrKeyNotFound) {
			return nil, release(&ErrKeyOperation{Operation: "remove interrupted rotation", KeyID: keyversion.Name(keyID, n), Err: err})
		}
	}

	attrs, err := s.nextVersionAttributes(ctx, b, backendName, cur.attrs, name)
	if err != nil {
		return nil, release(err)
	}
	priv, err := generateKeyWithAttributes(ctx, b, backendName, attrs)
	if err != nil {
		return nil, release(err)
	}

	// The record is written only while the stored one is still the record
	// read and this rotation still holds the claim; otherwise it fails with
	// a *keyversion.VersionConflictError. The claim then expired and passed
	// to another rotation or to a purge, which may already have listed the
	// key's versions -- a purge deletes the record and never lists them
	// again -- so the new key is removed here, or it would outlive the key
	// as an orphan. The name is this rotation's alone: a holder that takes
	// an expired claim over reserves a higher version, so no other rotation
	// creates or records a key under it. Only a definite conflict removes
	// the key; a store error may hide a write that went through.
	createdAt := s.processNow().UTC()
	if notBefore.After(createdAt) {
		createdAt = notBefore.UTC()
	}
	k.record.AddCurrent(next, createdAt, callerSubject(ctx))
	if amend != nil {
		if err := amend(k.record, next); err != nil {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), claimReleaseTimeout)
			defer cancel()
			if derr := b.DeleteKey(dctx, attrs); derr != nil && !errors.Is(derr, backend.ErrKeyNotFound) {
				err = errors.Join(err, &ErrKeyOperation{Operation: "remove unrecorded rotation", KeyID: name, Err: derr})
			}
			return nil, release(err)
		}
	}
	if err := store.CompareAndPut(ctx, k.tenant, token, read, k.record); err != nil {
		var conflict *keyversion.VersionConflictError
		if errors.As(err, &conflict) {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), claimReleaseTimeout)
			defer cancel()
			if derr := b.DeleteKey(dctx, attrs); derr != nil && !errors.Is(derr, backend.ErrKeyNotFound) {
				err = errors.Join(err, &ErrKeyOperation{Operation: "remove unrecorded rotation", KeyID: name, Err: derr})
			}
		}
		return nil, release(err)
	}
	if s.versionCommittedHook != nil {
		s.versionCommittedHook(keyID)
	}
	// The new version is committed: the rotation has happened whatever
	// follows. A failure to move the usage counters to it is logged, not
	// returned, and the next admission of the key moves them (admitKey).
	if err := s.keyRotated(ctx, k); err != nil {
		slog.Warn("key rotated; usage reconciliation deferred to the next use",
			"backend", k.backendName, "key_id", k.keyID, "version", next, "error", err)
	}
	return &rotation{version: next, attrs: attrs, key: priv}, nil
}

// checkRotatable refuses, with a *KeyRotationUnsupportedError, a key whose
// type rotateKey cannot create a next version of.
func checkRotatable(cur *types.KeyAttributes) error {
	if cur.QuantumAttributes != nil || cur.X25519Attributes != nil {
		return &KeyRotationUnsupportedError{KeyID: keyversion.BaseKeyID(cur.CN), Reason: "only RSA, ECDSA, Ed25519 and symmetric keys can be rotated"}
	}
	return nil
}

// nextVersionAttributes returns the attributes of a new version named name
// of the key whose current version is cur. The algorithm parameters are read
// from cur's public key rather than from the listing, which on several
// backends reports a default size or curve rather than the key's own. On a
// TPM2 backend the new version keeps cur's tenant scope and is bound to the
// TPM policy the policy registry records for cur.
func (s *XKMSService) nextVersionAttributes(ctx context.Context, b Backend, backendName string, cur *types.KeyAttributes, name string) (*types.KeyAttributes, error) {
	attrs := &types.KeyAttributes{
		CN:         name,
		Backend:    backendName,
		StoreType:  b.Type(),
		TenantID:   cur.TenantID,
		Partition:  cur.Partition,
		KeyType:    cur.KeyType,
		Hash:       cur.Hash,
		Exportable: cur.Exportable,
		Sensitive:  cur.Sensitive,
	}

	if err := checkRotatable(cur); err != nil {
		return nil, err
	}
	switch {
	case cur.IsSymmetric():
		attrs.SymmetricAlgorithm = cur.SymmetricAlgorithm
		attrs.KeyType = types.KeyTypeSecret
	default:
		if err := applyPublicKeyAlgorithm(ctx, b, cur, attrs); err != nil {
			return nil, err
		}
	}

	if attrs.StoreType == types.StoreTPM2 {
		policy, err := s.tpmPolicyOf(ctx, cur)
		if err != nil {
			return nil, err
		}
		attrs.TPMPolicy = policy
	}
	return attrs, nil
}

// applyPublicKeyAlgorithm sets attrs' algorithm and its parameters from the
// public key of cur.
func applyPublicKeyAlgorithm(ctx context.Context, b Backend, cur, attrs *types.KeyAttributes) error {
	pub, err := backendPublicKey(ctx, b, cur)
	if err != nil {
		return &ErrKeyOperation{Operation: "read current version", KeyID: cur.CN, Err: err}
	}
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		attrs.KeyAlgorithm = x509.RSA
		attrs.RSAAttributes = &types.RSAAttributes{KeySize: pub.N.BitLen()}
	case *ecdsa.PublicKey:
		attrs.KeyAlgorithm = x509.ECDSA
		attrs.ECCAttributes = &types.ECCAttributes{Curve: pub.Curve}
	case ed25519.PublicKey:
		attrs.KeyAlgorithm = x509.Ed25519
	default:
		return &KeyRotationUnsupportedError{KeyID: keyversion.BaseKeyID(cur.CN), Reason: fmt.Sprintf("unsupported public key type %T", pub)}
	}
	return nil
}

// backendPublicKey returns the public key of attrs through the backend's
// signer, or its decrypter for a key that cannot sign. GetKey is not used:
// the cloud KMS backends return no private key for a non-extractable key and
// reach it only through Signer and Decrypter.
func backendPublicKey(ctx context.Context, b Backend, attrs *types.KeyAttributes) (crypto.PublicKey, error) {
	signer, err := b.Signer(ctx, attrs)
	if err == nil {
		return signer.Public(), nil
	}
	decrypter, decErr := b.Decrypter(ctx, attrs)
	if decErr != nil {
		return nil, err
	}
	return decrypter.Public(), nil
}

// tpmPolicyOf returns the TPM policy the policy registry records for the
// TPM2 key cur, in cur's tenant scope, or "" when no TPM policy service is
// wired: the backend then has no scopes and binds every key the same way.
func (s *XKMSService) tpmPolicyOf(ctx context.Context, cur *types.KeyAttributes) (string, error) {
	svc := s.tpmPolicies.load()
	if svc == nil {
		return "", nil
	}
	assignment, err := svc.PolicyOf(ctx, recordTenant(cur.TenantID), tpmpolicy.ObjectKey, cur.CN)
	if err != nil {
		return "", &ErrKeyOperation{Operation: "read the TPM policy of the current version", KeyID: cur.CN, Err: err}
	}
	return assignment.Policy, nil
}

// deleteVersionsLocked deletes k's record and then every backend key of k --
// each version, and any key an interrupted rotation left -- newest first. The
// caller holds k's version lock.
//
// The record goes first. A failure part-way through the keys then leaves
// versions with no record, which resolve as an unrotated key and are all
// deleted again by a retry; the other order could leave a record naming keys
// that no longer exist, which a new key of the same ID would inherit.
func (s *XKMSService) deleteVersionsLocked(ctx context.Context, k *versionedKey) error {
	if store := s.keyVersions.load(); store != nil {
		if err := store.Delete(ctx, k.tenant, k.backendName, k.keyID); err != nil {
			return err
		}
	}
	numbers := slices.Sorted(maps.Keys(k.present))
	slices.Reverse(numbers)
	for _, n := range numbers {
		if err := k.backend.DeleteKey(ctx, k.present[n]); err != nil {
			return err
		}
	}
	return nil
}
