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

package authenticator

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	// defaultCredentialPrefix is the default key prefix for credential storage.
	defaultCredentialPrefix = "credentials/"

	// stateKey is the key suffix for authenticator state storage.
	stateKey = "state"

	// indexRetryInterval is the shortest time between a failed index build and
	// the next one, so that requests arriving while storage stays broken do not
	// each start a scan of it.
	indexRetryInterval = time.Second
)

// credentialMeta holds non-sensitive lookup metadata for a single credential.
// Only the credential ID, the discoverable flag and the credProtect level are
// stored — no private keys or sensitive data touch the index.
type credentialMeta struct {
	credentialID []byte
	discoverable bool
	protection   indexedCredProtect
}

// indexedCredProtect is the credProtect level an index entry carries.
//
// It is deliberately distinct from StoredCredential.CredProtect, whose zero
// value means "the extension was not requested" and is usable without
// restriction (level 1). Here the zero value means "never recorded": an entry
// built without a level, however that happened, must fail closed. Every writer
// therefore records the level explicitly through indexedProtectionOf, and the
// zero value is read as level 3 (userVerificationRequired) by level.
type indexedCredProtect uint8

// indexedProtectionOf maps a stored credential's protection level to its index
// representation, resolving the unset stored value to the level 1 it denotes.
func indexedProtectionOf(credential *StoredCredential) indexedCredProtect {
	if credential.CredProtect == CredProtectNone {
		return indexedCredProtect(CredProtectUserVerificationOptional)
	}
	return indexedCredProtect(credential.CredProtect)
}

// level returns the credProtect level to enforce for the entry, reading a
// never-recorded level as userVerificationRequired.
func (p indexedCredProtect) level() uint8 {
	if p == 0 {
		return CredProtectUserVerificationRequired
	}
	return uint8(p)
}

// BackendStorage adapts xkms.StorageBackend to StatefulCredentialStorage.
// This allows the FIDO2 authenticator to use any go-xkms storage backend
// for credential persistence, including file-based and cloud storage.
//
// An in-memory rpIndex maps RPID → credential metadata for O(1) existence
// checks and O(k) targeted loads (where k = credentials for the target RP).
// The index is built asynchronously in a goroutine so construction does not
// block on storage I/O. Methods fall back to full scans until the index is ready.
// A build that meets a storage error leaves the index not ready, and a later
// lookup starts another one.
//
// Thread-safe using a read-write mutex.
type BackendStorage struct {
	backend    xkms.StorageBackend
	prefix     string // key prefix, e.g., "fido2/authenticator/"
	rpIndex    map[string][]credentialMeta
	indexReady atomic.Bool
	indexDone  chan struct{} // closed when the first index build completes

	// indexBuilding is held by the one index build that may run at a time.
	// indexFailedAt is when the last build failed, zero if none has, and is
	// accessed only by the holder of indexBuilding.
	indexBuilding atomic.Bool
	indexFailedAt time.Time

	// indexChanged holds the storage keys stored or deleted since the running
	// index build began, nil while none runs. For these the rpIndex is newer
	// than what the build read. Guarded by mu.
	indexChanged map[string]struct{}

	mu     sync.RWMutex
	closed bool
}

// NewBackendStorage creates a new BackendStorage using the given storage backend.
// The prefix is prepended to all storage keys to namespace the authenticator data.
// If prefix is empty, "fido2/authenticator/" is used as the default.
//
// Example prefixes:
//   - "fido2/authenticator/" (default)
//   - "myapp/fido2/"
//   - "tenant-123/authenticator/"
func NewBackendStorage(backend xkms.StorageBackend, prefix string) (*BackendStorage, error) {
	if backend == nil {
		return nil, ErrNilStorage
	}

	if prefix == "" {
		prefix = "fido2/authenticator/"
	}

	// Ensure prefix ends with /
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	bs := &BackendStorage{
		backend:   backend,
		prefix:    prefix,
		rpIndex:   make(map[string][]credentialMeta),
		indexDone: make(chan struct{}),
	}

	// Build the in-memory RP index asynchronously so construction
	// does not block on storage I/O. Methods fall back to full scans
	// until indexReady is set.
	bs.indexBuilding.Store(true)
	go func() {
		defer close(bs.indexDone)
		bs.buildIndexAsync()
	}()

	return bs, nil
}

// Store persists a credential to the backend storage.
// The credential is serialized to JSON and stored with a key based on its ID.
// Returns ErrInvalidCredentialID if the credential ID is nil or empty.
// Returns ErrStorageClosed if the storage has been closed.
func (b *BackendStorage) Store(credential *StoredCredential) error {
	if credential == nil || len(credential.CredentialID) == 0 {
		return ErrInvalidCredentialID
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return ErrStorageClosed
	}

	// Serialize credential to JSON
	data, err := json.Marshal(credential)
	if err != nil {
		return ErrSerializationFailed
	}

	// Build the storage key
	key := b.credentialKey(credential.CredentialID)

	// Store in backend
	if err := b.backend.Put(context.Background(), key, data); err != nil {
		return wrapStorageError(err)
	}

	// Update the RP index
	b.indexMarkChanged(key)
	b.indexUpsert(credential)

	return nil
}

// Load retrieves a credential by its ID from the backend storage.
// Returns ErrCredentialNotFound if the credential does not exist.
// Returns ErrInvalidCredentialID if the credential ID is nil or empty.
// Returns ErrStorageClosed if the storage has been closed.
func (b *BackendStorage) Load(credentialID []byte) (*StoredCredential, error) {
	if len(credentialID) == 0 {
		return nil, ErrInvalidCredentialID
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return nil, ErrStorageClosed
	}

	key := b.credentialKey(credentialID)

	data, err := b.backend.Get(context.Background(), key)
	if err != nil {
		if errors.Is(err, xkms.ErrStorageNotFound) {
			return nil, ErrCredentialNotFound
		}
		return nil, wrapStorageError(err)
	}

	var credential StoredCredential
	if err := json.Unmarshal(data, &credential); err != nil {
		return nil, ErrDeserializationFailed
	}

	return &credential, nil
}

// LoadByRPID retrieves all credentials for a relying party.
// When the RP index is ready, only matching credentials are loaded (O(k)).
// Before the index is ready, falls back to a full scan (O(n)).
// Returns an empty slice if no credentials exist for the given RPID.
// Returns ErrInvalidRPIDEmpty if the rpID is empty.
// Returns ErrStorageClosed if the storage has been closed.
func (b *BackendStorage) LoadByRPID(rpID string) ([]*StoredCredential, error) {
	if rpID == "" {
		return nil, ErrInvalidRPIDEmpty
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return nil, ErrStorageClosed
	}

	// When the index is ready, do O(k) targeted loads.
	if b.indexReady.Load() {
		metas := b.rpIndex[rpID]
		if len(metas) == 0 {
			return nil, nil
		}

		result := make([]*StoredCredential, 0, len(metas))
		for _, meta := range metas {
			key := b.credentialKey(meta.credentialID)
			data, err := b.backend.Get(context.Background(), key)
			if err != nil {
				continue
			}

			var credential StoredCredential
			if err := json.Unmarshal(data, &credential); err != nil {
				continue
			}

			result = append(result, &credential)
		}

		return result, nil
	}

	// Fallback: full scan when index is not yet ready.
	b.retryIndexBuild()
	return b.loadByRPIDFullScan(rpID)
}

// loadByRPIDFullScan lists all credentials and filters by RPID.
// Must be called with at least a read lock held.
func (b *BackendStorage) loadByRPIDFullScan(rpID string) ([]*StoredCredential, error) {
	credPrefix := b.prefix + defaultCredentialPrefix

	keys, err := b.backend.List(context.Background(), credPrefix)
	if err != nil {
		return nil, wrapStorageError(err)
	}

	var result []*StoredCredential
	for _, key := range keys {
		data, err := b.backend.Get(context.Background(), key)
		if err != nil {
			continue
		}

		var credential StoredCredential
		if err := json.Unmarshal(data, &credential); err != nil {
			continue
		}

		if credential.RPID == rpID {
			result = append(result, &credential)
		}
	}

	return result, nil
}

// Delete removes a credential by its ID from the backend storage.
// Returns ErrCredentialNotFound if the credential does not exist.
// Returns ErrInvalidCredentialID if the credential ID is nil or empty.
// Returns ErrStorageClosed if the storage has been closed.
func (b *BackendStorage) Delete(credentialID []byte) error {
	if len(credentialID) == 0 {
		return ErrInvalidCredentialID
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return ErrStorageClosed
	}

	key := b.credentialKey(credentialID)

	// Load the credential before deleting to get its RPID for index removal.
	data, getErr := b.backend.Get(context.Background(), key)
	var rpID string
	if getErr == nil {
		var cred StoredCredential
		if jsonErr := json.Unmarshal(data, &cred); jsonErr == nil {
			rpID = cred.RPID
		}
	}

	if err := b.backend.Delete(context.Background(), key); err != nil {
		if errors.Is(err, xkms.ErrStorageNotFound) {
			return ErrCredentialNotFound
		}
		return wrapStorageError(err)
	}

	// Remove from RP index
	b.indexMarkChanged(key)
	if rpID != "" {
		b.indexRemove(rpID, credentialID)
	}

	return nil
}

// Count returns the total number of stored credentials.
// Returns ErrStorageClosed if the storage has been closed.
func (b *BackendStorage) Count() (int, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return 0, ErrStorageClosed
	}

	credPrefix := b.prefix + defaultCredentialPrefix

	keys, err := b.backend.List(context.Background(), credPrefix)
	if err != nil {
		return 0, wrapStorageError(err)
	}

	return len(keys), nil
}

// CountDiscoverable returns the number of discoverable (resident) credentials.
// This operation requires loading all credentials to check the Discoverable flag.
// Returns ErrStorageClosed if the storage has been closed.
func (b *BackendStorage) CountDiscoverable() (int, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return 0, ErrStorageClosed
	}

	credPrefix := b.prefix + defaultCredentialPrefix

	keys, err := b.backend.List(context.Background(), credPrefix)
	if err != nil {
		return 0, wrapStorageError(err)
	}

	count := 0
	for _, key := range keys {
		data, err := b.backend.Get(context.Background(), key)
		if err != nil {
			continue
		}

		var credential StoredCredential
		if err := json.Unmarshal(data, &credential); err != nil {
			continue
		}

		if credential.Discoverable {
			count++
		}
	}

	return count, nil
}

// storedState is the JSON form of the state: SerializableState and the records
// that name how the key each PIN protects was derived.
type storedState struct {
	SerializableState

	// SOPINDerivation is the record of the SO PIN's Storage Master Key.
	SOPINDerivation *kdf.PasswordKeyParams `json:"so_pin_derivation,omitempty"`

	// UserPINDerivation is the record of the user PIN's User Master Key.
	UserPINDerivation *kdf.PasswordKeyParams `json:"user_pin_derivation,omitempty"`
}

// SaveState persists the authenticator state to the backend storage.
// The state is serialized to JSON using SerializableState.
// Returns ErrStorageClosed if the storage has been closed.
func (b *BackendStorage) SaveState(state *AuthenticatorState) error {
	if state == nil {
		return ErrInvalidParameter
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return ErrStorageClosed
	}

	// Convert to serializable form
	serializable, err := stateToSerializable(state)
	if err != nil {
		return err
	}

	// Serialize to JSON
	stored := storedState{SerializableState: *serializable, UserPINDerivation: state.userPINDerivation}
	if state.SOPINManager != nil {
		stored.SOPINDerivation = state.SOPINManager.derivation
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return ErrSerializationFailed
	}

	// Store in backend
	key := b.prefix + stateKey
	if err := b.backend.Put(context.Background(), key, data); err != nil {
		return wrapStorageError(err)
	}

	return nil
}

// LoadState retrieves the persisted authenticator state from the backend storage.
// Returns ErrStateNotFound if no state has been saved.
// Returns ErrStorageClosed if the storage has been closed.
func (b *BackendStorage) LoadState() (*AuthenticatorState, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return nil, ErrStorageClosed
	}

	key := b.prefix + stateKey

	data, err := b.backend.Get(context.Background(), key)
	if err != nil {
		if errors.Is(err, xkms.ErrStorageNotFound) {
			return nil, ErrStateNotFound
		}
		return nil, wrapStorageError(err)
	}

	var stored storedState
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, ErrIncompatibleState{
			StorageKey: key,
			Size:       len(data),
			Cause:      err,
		}
	}

	state, err := serializableToState(&stored.SerializableState)
	if err != nil {
		return nil, err
	}
	state.userPINDerivation = stored.UserPINDerivation
	if state.SOPINManager != nil && stored.SOPINDerivation != nil {
		state.SOPINManager.adoptDerivation(stored.SOPINDerivation)
	}
	return state, nil
}

// Close releases resources and marks the storage as closed.
// Note: This does NOT close the underlying backend, as it may be shared.
// After Close is called, all other methods return ErrStorageClosed.
// Close is idempotent and may be called multiple times safely.
func (b *BackendStorage) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return nil
	}

	b.closed = true

	return nil
}

// Clear removes all stored credentials from the backend storage.
// This implements the ClearableStorage interface for efficient reset operations.
// A failed deletion does not stop the others; the errors are returned together,
// and the credentials that are left stay in the index.
// Returns ErrStorageClosed if the storage has been closed.
func (b *BackendStorage) Clear() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return ErrStorageClosed
	}

	credPrefix := b.prefix + defaultCredentialPrefix

	// List all credential keys
	keys, err := b.backend.List(context.Background(), credPrefix)
	if err != nil {
		return wrapStorageError(err)
	}

	// Delete each credential, continuing after a failure to ensure maximum
	// cleanup. One that is already gone needs no deletion.
	var deleteErrs []error
	left := make(map[string]struct{})
	for _, key := range keys {
		err := b.backend.Delete(context.Background(), key)
		if err != nil && !errors.Is(err, xkms.ErrStorageNotFound) {
			deleteErrs = append(deleteErrs, err)
			left[key] = struct{}{}
			continue
		}
		b.indexMarkChanged(key)
	}

	// Reset the RP index to the credentials that could not be deleted
	rpIndex := make(map[string][]credentialMeta)
	for rpID, metas := range b.rpIndex {
		for _, meta := range metas {
			if _, ok := left[b.credentialKey(meta.credentialID)]; ok {
				rpIndex[rpID] = append(rpIndex[rpID], meta)
			}
		}
	}
	b.rpIndex = rpIndex

	return wrapStorageError(errors.Join(deleteErrs...))
}

// ListAll returns all credential IDs in storage.
// This implements the ListableStorage interface.
// Returns ErrStorageClosed if the storage has been closed.
func (b *BackendStorage) ListAll() ([][]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return nil, ErrStorageClosed
	}

	credPrefix := b.prefix + defaultCredentialPrefix

	// List all credential keys
	keys, err := b.backend.List(context.Background(), credPrefix)
	if err != nil {
		return nil, wrapStorageError(err)
	}

	result := make([][]byte, 0, len(keys))
	for _, key := range keys {
		// Extract credential ID from key (remove prefix)
		hexID := strings.TrimPrefix(key, credPrefix)
		if hexID == key {
			// Key didn't have expected prefix, skip
			continue
		}

		// Decode hex credential ID
		credID, err := hex.DecodeString(hexID)
		if err != nil {
			// Invalid hex encoding, skip
			continue
		}

		result = append(result, credID)
	}

	return result, nil
}

// credentialKey builds the storage key for a credential.
func (b *BackendStorage) credentialKey(credentialID []byte) string {
	return b.prefix + defaultCredentialPrefix + hex.EncodeToString(credentialID)
}

// IndexReady returns true when a background index build has read all stored
// credentials. It stays false after a build that met a storage error.
func (b *BackendStorage) IndexReady() bool {
	return b.indexReady.Load()
}

// WaitForIndex blocks until the first background index build has ended. The
// index is not ready afterwards if that build met a storage error.
func (b *BackendStorage) WaitForIndex() {
	<-b.indexDone
}

// HasCredentialsForRP returns true if any credentials exist for the given RPID.
// This is an O(1) index lookup with zero storage I/O.
// Returns false if the index is not yet ready.
func (b *BackendStorage) HasCredentialsForRP(rpID string) bool {
	if !b.indexReady.Load() {
		b.retryIndexBuild()
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.rpIndex[rpID]) > 0
}

// HasDiscoverableForRP returns true if any discoverable (resident) credential
// for the given RPID may be disclosed to a request without an allowList whose
// user-verification state is uvPerformed. The CTAP 2.1 §12.1 credProtect rules
// are applied from the indexed level, so this is an O(k) scan of the RP's
// index entries (typically 1-3 credentials per RP) with zero storage I/O.
// Returns false if the index is not yet ready.
func (b *BackendStorage) HasDiscoverableForRP(rpID string, uvPerformed bool) bool {
	if !b.indexReady.Load() {
		b.retryIndexBuild()
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, meta := range b.rpIndex[rpID] {
		if meta.discoverable && credProtectSatisfied(meta.protection.level(), false, uvPerformed) {
			return true
		}
	}
	return false
}

// retryIndexBuild starts another index build after one that failed. It does
// nothing while a build runs or until indexRetryInterval has passed since the
// failure. It takes no lock, so it may be called with b.mu held.
func (b *BackendStorage) retryIndexBuild() {
	if !b.indexBuilding.CompareAndSwap(false, true) {
		return
	}
	if b.indexReady.Load() || b.indexFailedAt.IsZero() || time.Since(b.indexFailedAt) < indexRetryInterval {
		b.indexBuilding.Store(false)
		return
	}
	go b.buildIndexAsync()
}

// buildIndexAsync scans all existing credentials and populates the rpIndex.
// Runs in a goroutine whose starter has set indexBuilding. Storage I/O is
// performed without holding locks, then the results are merged under the write
// lock (preserving any Store/Delete/Clear that arrived concurrently). On a
// storage error the index stays not ready, so lookups keep scanning storage
// instead of missing credentials that could not be read.
func (b *BackendStorage) buildIndexAsync() {
	defer b.indexBuilding.Store(false)

	scanned, err := b.scanIndexEntries()

	b.mu.Lock()
	defer b.mu.Unlock()
	changed := b.indexChanged
	b.indexChanged = nil

	if err != nil {
		b.indexFailedAt = time.Now()
		return
	}

	// Merge scanned entries into rpIndex under the write lock. A credential
	// stored or deleted since the scan began is left as the rpIndex has it, and
	// an entry that an earlier Store added is not added twice.
	for rpID, metas := range scanned {
		for _, meta := range metas {
			if _, ok := changed[b.credentialKey(meta.credentialID)]; ok {
				continue
			}
			if !b.indexHasCredential(rpID, meta.credentialID) {
				b.rpIndex[rpID] = append(b.rpIndex[rpID], meta)
			}
		}
	}

	b.indexReady.Store(true)
}

// scanIndexEntries reads all stored credentials and returns their index
// entries by RPID. A record that does not parse, or that was deleted after it
// was listed, is skipped; any other storage error ends the scan. Must be called
// without b.mu held. Changes made from here on are recorded in indexChanged.
func (b *BackendStorage) scanIndexEntries() (map[string][]credentialMeta, error) {
	b.mu.Lock()
	closed := b.closed
	b.indexChanged = make(map[string]struct{})
	b.mu.Unlock()
	if closed {
		return nil, ErrStorageClosed
	}

	keys, err := b.backend.List(context.Background(), b.prefix+defaultCredentialPrefix)
	if err != nil {
		return nil, wrapStorageError(err)
	}

	scanned := make(map[string][]credentialMeta, len(keys))
	for _, key := range keys {
		data, err := b.backend.Get(context.Background(), key)
		if errors.Is(err, xkms.ErrStorageNotFound) {
			continue
		}
		if err != nil {
			return nil, wrapStorageError(err)
		}

		var cred StoredCredential
		if err := json.Unmarshal(data, &cred); err != nil {
			continue
		}

		if cred.RPID == "" || len(cred.CredentialID) == 0 {
			continue
		}

		scanned[cred.RPID] = append(scanned[cred.RPID], credentialMeta{
			credentialID: cred.CredentialID,
			discoverable: cred.Discoverable,
			protection:   indexedProtectionOf(&cred),
		})
	}

	return scanned, nil
}

// indexMarkChanged records that the credential under the given storage key was
// stored or deleted, for the index build that is running, if any. Must be
// called with the write lock held, after the backend has made the change.
func (b *BackendStorage) indexMarkChanged(key string) {
	if b.indexChanged != nil {
		b.indexChanged[key] = struct{}{}
	}
}

// indexHasCredential checks if a credential ID already exists in the rpIndex
// for the given RPID. Must be called with at least a read lock held.
func (b *BackendStorage) indexHasCredential(rpID string, credentialID []byte) bool {
	for _, meta := range b.rpIndex[rpID] {
		if bytes.Equal(meta.credentialID, credentialID) {
			return true
		}
	}
	return false
}

// indexUpsert adds or updates the rpIndex entry for a credential that was just
// persisted, so the index carries the same discoverable flag and credProtect
// level as storage. Must be called with the write lock held.
func (b *BackendStorage) indexUpsert(credential *StoredCredential) {
	metas := b.rpIndex[credential.RPID]
	protection := indexedProtectionOf(credential)

	// Check if entry already exists (update case, e.g., signCount increment)
	for i, meta := range metas {
		if bytes.Equal(meta.credentialID, credential.CredentialID) {
			metas[i].discoverable = credential.Discoverable
			metas[i].protection = protection
			return
		}
	}

	// New entry
	idCopy := make([]byte, len(credential.CredentialID))
	copy(idCopy, credential.CredentialID)
	b.rpIndex[credential.RPID] = append(metas, credentialMeta{
		credentialID: idCopy,
		discoverable: credential.Discoverable,
		protection:   protection,
	})
}

// indexRemove removes a credential entry from the rpIndex.
// Must be called with the write lock held.
func (b *BackendStorage) indexRemove(rpID string, credentialID []byte) {
	metas := b.rpIndex[rpID]
	for i, meta := range metas {
		if bytes.Equal(meta.credentialID, credentialID) {
			// Remove by swapping with last element (order doesn't matter)
			metas[i] = metas[len(metas)-1]
			metas = metas[:len(metas)-1]
			if len(metas) == 0 {
				delete(b.rpIndex, rpID)
			} else {
				b.rpIndex[rpID] = metas
			}
			return
		}
	}
}

// wrapStorageError wraps a storage backend error with ErrStorageError.
func wrapStorageError(err error) error {
	if err == nil {
		return nil
	}
	return errors.Join(ErrStorageError, err)
}

// Ensure BackendStorage implements StatefulCredentialStorage.
var _ StatefulCredentialStorage = (*BackendStorage)(nil)

// Ensure BackendStorage implements CredentialStorage.
var _ CredentialStorage = (*BackendStorage)(nil)

// Ensure BackendStorage implements ClearableStorage.
var _ ClearableStorage = (*BackendStorage)(nil)

// Ensure BackendStorage implements ListableStorage.
var _ ListableStorage = (*BackendStorage)(nil)

// Ensure BackendStorage implements CredentialIndexer.
var _ CredentialIndexer = (*BackendStorage)(nil)
