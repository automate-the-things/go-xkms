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

package pkcs8

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	ecdhpkg "github.com/jeremyhahn/go-xkms/pkg/crypto/ecdh"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/x25519"
	"github.com/jeremyhahn/go-xkms/pkg/encoding"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/youmark/pkcs8"
)

// PKCS8Backend implements the Backend interface using PKCS#8 encoding
// for key storage. Keys are stored using the provided storage Backend implementation.
//
// This backend is software-based and supports RSA, ECDSA, and Ed25519 keys.
// Keys can be optionally encrypted with a password using PKCS#8 encryption.
//
// Security: by default the backend is fail-closed — GenerateKey returns
// ErrPlaintextKeyNotAllowed when no password is provided. Set
// Config.AllowPlaintextKeys to opt into unencrypted persistence.
//
// Thread-safe: Yes, uses a read-write mutex for concurrent access.
type PKCS8Backend struct {
	storage        storage.Backend
	closed         bool
	allowPlaintext bool
	mu             sync.RWMutex

	// afterGenerate, when set (tests only), runs after GenerateKey has
	// generated and encoded a key and before it takes mu to store it.
	afterGenerate func(*types.KeyAttributes)
}

// storeLocks holds one mutex per key store, shared by every PKCS8Backend in
// the process that keeps its keys there. GenerateKey and DeleteKey each run
// their sequence of key blob, record and marker writes under it, so two
// instances over one store never interleave them -- a store without the
// guarded removal has nothing else that orders them. Instances in different
// processes are ordered only by the store's guarded removals (see
// removeRecord, removeKeyBlob and removeOrphanRecord); a store shared across
// processes needs them. The lock is found by the store's pointer: two
// wrappers around one store get two locks and are ordered only by those
// guarded removals, like instances in different processes, and an entry
// stays for the life of the process.
var storeLocks sync.Map

// lockStore locks the mutex storeLocks holds for s and returns its unlock. A
// store that is no pointer has no identity to share a lock by and is not
// locked.
func lockStore(s storage.Backend) func() {
	v := reflect.ValueOf(s)
	if !v.IsValid() || v.Kind() != reflect.Pointer {
		return func() {}
	}
	m, _ := storeLocks.LoadOrStore(v.Pointer(), &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// Type returns the backend type identifier.
func (b *PKCS8Backend) Type() types.BackendType {
	return types.BackendTypeSoftware
}

// Capabilities returns what features this backend supports.
func (b *PKCS8Backend) Capabilities() types.Capabilities {
	return types.Capabilities{
		Keys:                true,
		HardwareBacked:      false,
		Signing:             true,
		Decryption:          true,
		KeyRotation:         true,
		SymmetricEncryption: false,
		Sealing:             true,  // Sealer, under a key derived from a stored one
		Import:              false, // no backend.ImportBackend; the software backend imports into this one
		Export:              false, // no backend.ExportBackend
		KeyAgreement:        true,  // PKCS#8 supports ECDH key agreement (P-256, P-384, P-521, X25519)
		ECIES:               false,
		KeyAlgorithms: types.KeyAlgorithms{
			RSAKeySizes: []int{types.RSAKeySize2048, types.RSAKeySize3072, types.RSAKeySize4096},
			ECDSACurves: []string{"P-256", "P-384", "P-521"},
			Ed25519:     true,
			X25519:      true,
		},
	}
}

// keyMetadataSchemaVersion is the schema version of keyMetadata: it carries
// SchemaVersion, CN, KeyType, StoreType, KeyAlgorithm, TenantID, Partition,
// Exportable, Hash and KeyOrigin. There is a single supported shape; every
// field is read directly from whatever record exists, with no
// version-gated inference.
const keyMetadataSchemaVersion = 2

// keyMetadata is the record persisted alongside a key's PKCS#8 bytes to carry
// the attributes the key identifier cannot express.
//
// The identifier produced by types.KeyAttributes.ID() is
// [tenant:][partition:]storetype:keytype:cn:algorithm. A tenant-scoped key
// with no partition and an untenanted key with a partition therefore produce
// identifiers of the same shape, and nothing in the string says which of the
// two the leading segment is. The tenant has to be recoverable -- a
// tenant-scoped view of a backend filters ListKeys on
// types.KeyAttributes.TenantID, and a key that reports no tenant is invisible
// to the tenant that owns it -- so it is recorded here rather than inferred.
//
// The record is written through the backend's own storage.Backend, the same
// seam the key material goes through, so it inherits whatever barrier
// encryption protects the key it describes.
type keyMetadata struct {
	// SchemaVersion identifies the shape of this record.
	SchemaVersion int `json:"schema_version,omitempty"`

	// CN, KeyType, StoreType and KeyAlgorithm mirror the identifier's own
	// segments. They were present before the schema was versioned and are
	// kept so an operator reading a record out of storage can identify the
	// key it belongs to without parsing the path.
	CN           string `json:"cn"`
	KeyType      string `json:"key_type"`
	StoreType    string `json:"store_type"`
	KeyAlgorithm string `json:"key_algorithm"`

	// TenantID is the tenant that owns the key, empty for an untenanted key.
	TenantID string `json:"tenant_id,omitempty"`

	// Partition is the key's partition, empty when unpartitioned.
	Partition string `json:"partition,omitempty"`

	// Exportable mirrors types.KeyAttributes.Exportable as supplied by the
	// caller at key creation time.
	Exportable bool `json:"exportable"`

	// Hash is the digest the key is configured to use, as crypto.Hash's
	// numeric value. The identifier cannot express it, and before this record
	// carried it a digest set at import was simply discarded — the field was
	// inert rather than merely unpersisted (#162).
	Hash uint `json:"hash,omitempty"`

	// KeyOrigin records whether the key was generated in place or imported.
	// Unlike every other field here it is never supplied by a caller: the
	// service layer stamps it from the code path that ran, so that a relying
	// party reading it is reading a fact rather than an assertion.
	KeyOrigin string `json:"key_origin,omitempty"`

	// Nonce is random per written record. Two keys created one after the
	// other under the same identifier with the same attributes would
	// otherwise have byte-identical records, and a guarded removal that
	// matches the record it read could then remove the other key's record.
	Nonce string `json:"nonce,omitempty"`
}

// newKeyMetadata builds the current-schema record for attrs.
func newKeyMetadata(attrs *types.KeyAttributes) *keyMetadata {
	return &keyMetadata{
		SchemaVersion: keyMetadataSchemaVersion,
		CN:            attrs.CN,
		KeyType:       attrs.KeyType.String(),
		StoreType:     string(attrs.StoreType),
		KeyAlgorithm:  attrs.KeyAlgorithm.String(),
		TenantID:      attrs.TenantID,
		Partition:     string(attrs.Partition),
		Exportable:    attrs.Exportable,
		Hash:          uint(attrs.Hash),
		KeyOrigin:     string(attrs.KeyOrigin),
		Nonce:         rand.Text(),
	}
}

// metadataPath returns the storage path of keyID's metadata record.
//
// This package has always written the record to "meta/{id}", where
// pkg/storage's shared storage.MetadataPath helper uses "meta/{id}.json".
// Moving to the shared helper would leave every record written before that
// move unreadable, which would silently downgrade every existing exportable
// key to non-exportable, so the path this package already wrote is the path
// it keeps. Unifying the two requires a migration that reads both.
func metadataPath(keyID string) string {
	return "meta/" + keyID
}

// deleteIntentPath returns the storage path of the delete-intent marker
// DeleteKey writes for keyID before it removes anything. The marker holds a
// copy of the metadata record, so while it exists a key blob whose record is
// already gone is still listed under its tenant, and the next DeleteKey of the
// key -- a retry, or a purge of the tenant -- finishes the delete.
func deleteIntentPath(keyID string) string {
	return "deleting/" + keyID
}

// loadKeyMetadata returns the metadata record stored for keyID at path -- the
// record itself or a delete-intent marker's copy of it -- or nil when no
// readable record exists there.
//
// A missing or corrupt record is not an error: keys written before this
// package persisted metadata have none at all, and failing ListKeys for that
// reason would hide every one of them. Callers fall back to reading the
// identifier itself, which is how those keys were always read. A failure of
// the store to read it is returned.
func (b *PKCS8Backend) loadKeyMetadata(ctx context.Context, keyID, path string) (*keyMetadata, error) {
	data, err := b.storage.Get(ctx, path)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		// A record that cannot be read is not a missing one: it may be the
		// only record of the key's tenant, and a listing that went on without
		// it would put the key under the wrong tenant -- where a tenant purge
		// passes over it and counts it gone. The listing fails instead.
		return nil, &errs.Wrapped{Msg: "failed to read key metadata " + path, Err: err}
	}
	return parseKeyMetadata(keyID, path, data), nil
}

// scanKeyMetadata reads the store's metadata records in one call, keyed by
// storage path, for a listing that needs the record of every key. Reading
// them one by one costs one authorized, audited read per key on the qrdb
// store, each of them waiting for a disk sync, so resolving one key in a
// store of a few hundred took longer than an API response may (#4159).
//
// It reports no error: a scan that fails returns the records it reached, and
// the caller reads a record missing here on its own, which reports the error
// of that key's record.
func (b *PKCS8Backend) scanKeyMetadata(ctx context.Context) map[string][]byte {
	records := make(map[string][]byte)
	if err := b.storage.Scan(ctx, metadataPath(""), func(path string, data []byte) error {
		records[path] = data
		return nil
	}); err != nil {
		slog.Debug("pkcs8: key metadata scan incomplete; missing records are read one by one", "error", err)
	}
	return records
}

// listedKeyMetadata returns the metadata of keyID from records, the result of
// scanKeyMetadata, or reads it when records does not hold it.
func (b *PKCS8Backend) listedKeyMetadata(ctx context.Context, keyID string, records map[string][]byte) (*keyMetadata, error) {
	path := metadataPath(keyID)
	if data, ok := records[path]; ok {
		return parseKeyMetadata(keyID, path, data), nil
	}
	return b.loadKeyMetadata(ctx, keyID, path)
}

// parseKeyMetadata decodes the metadata record of keyID read from path, or
// returns nil for a record that is corrupt or of another schema version (see
// loadKeyMetadata).
func parseKeyMetadata(keyID, path string, data []byte) *keyMetadata {
	var metadata keyMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		slog.Debug("pkcs8: failed to parse key metadata",
			"keyID", keyID, "metaKey", path, "error", err)
		return nil
	}
	if metadata.SchemaVersion != keyMetadataSchemaVersion {
		// There is a single supported schema, so a record stamped with any
		// other version -- including the pre-tenant shape that predates
		// SchemaVersion existing at all, which decodes as 0 -- is invalid
		// data, not a shape to interpret. It is discarded exactly like a
		// corrupt record: the identifier's own parse stands, and
		// resolveKeyOrigin resolves KeyOriginUnknown for it.
		slog.Debug("pkcs8: key metadata record uses an unsupported schema version",
			"keyID", keyID, "metaKey", path,
			"schemaVersion", metadata.SchemaVersion, "want", keyMetadataSchemaVersion)
		return nil
	}
	return &metadata
}

// readOptional returns the value stored at key, or nil when there is none.
func (b *PKCS8Backend) readOptional(ctx context.Context, key string) ([]byte, error) {
	data, err := b.storage.Get(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	return data, err
}

// compareAndDelete removes key only while it still holds expected, and reports
// whether it did. guarded is false when the store offers no guarded removal;
// the caller then decides what is safe where it stands.
func (b *PKCS8Backend) compareAndDelete(ctx context.Context, key string, expected []byte) (deleted, guarded bool, err error) {
	cad, ok := b.storage.(storage.CompareAndDeleter)
	if !ok {
		return false, false, nil
	}
	deleted, err = cad.CompareAndDelete(ctx, key, expected)
	if errors.Is(err, storage.ErrCompareAndDeleteUnsupported) {
		return false, false, nil
	}
	return deleted, true, err
}

// removeRecord removes keyID's metadata record, which held record when
// DeleteKey read it, and reports whether DeleteKey goes on to the key blob.
//
// The removal is guarded on the bytes read. When the record is gone by then,
// a concurrent delete of the same key removed it, and this delete goes on
// with it. When it holds other bytes, it belongs to a key created since --
// whose blob replaced the one this delete was asked to remove -- and that key
// is left whole: this delete removes only its own marker.
//
// A store without the guarded removal gets a plain one. It is safe here
// because the key blob goes after it: a record that belonged to a key created
// meanwhile was written after that key's blob, so this delete then removes
// that key whole, and the marker keeps the blob listed until it does. Two
// instances in one process over the store do not interleave (see lockStore);
// a key created meanwhile by another process has its record, left without
// its blob, removed by removeOrphanRecord.
func (b *PKCS8Backend) removeRecord(ctx context.Context, keyID string, record []byte) (bool, error) {
	metaKey := metadataPath(keyID)
	deleted, guarded, err := b.compareAndDelete(ctx, metaKey, record)
	if !guarded {
		err = b.storage.Delete(ctx, metaKey)
		if err == nil || errors.Is(err, storage.ErrNotFound) {
			return true, nil
		}
		return false, &errs.Wrapped{Msg: "failed to delete key metadata", Err: err}
	}
	if err != nil {
		return false, &errs.Wrapped{Msg: "failed to delete key metadata", Err: err}
	}
	if deleted {
		return true, nil
	}
	current, err := b.readOptional(ctx, metaKey)
	if err != nil {
		return false, &errs.Wrapped{Msg: "failed to read key metadata", Err: err}
	}
	if current == nil {
		return true, nil
	}
	return false, b.removeIntent(ctx, keyID, record)
}

// removeIntent removes keyID's delete-intent marker once nothing it covers is
// left, guarded on the bytes this delete wrote or read, so a marker another
// delete wrote since for a key created after stays. A store without the
// guarded removal compares and then removes; that leaves a narrow window in
// which a marker written in between is removed, which only such a store has.
func (b *PKCS8Backend) removeIntent(ctx context.Context, keyID string, intent []byte) error {
	intentKey := deleteIntentPath(keyID)
	_, guarded, err := b.compareAndDelete(ctx, intentKey, intent)
	if !guarded {
		var current []byte
		current, err = b.readOptional(ctx, intentKey)
		if err == nil && bytes.Equal(current, intent) {
			err = b.storage.Delete(ctx, intentKey)
		}
		if errors.Is(err, storage.ErrNotFound) {
			err = nil
		}
	}
	if err != nil {
		return &errs.Wrapped{Msg: "failed to remove the key deletion marker", Err: err}
	}
	return nil
}

// writeIntent writes keyID's delete-intent marker holding record, the record
// this delete read, and reports whether the delete goes on.
//
// A marker already there holding the same record is this generation's and
// stays. One holding another record is replaced only while the stored record
// is still the one this delete read -- the marker is then an earlier
// generation's, whose delete stopped -- and the replacement is guarded on the
// marker read. Otherwise the generation this delete read is gone, and the
// marker belongs to a newer one whose interrupted delete needs it: this
// delete stops there and removes nothing. A marker is created only where
// there is none; a store without the guarded swap gets a plain replacement.
func (b *PKCS8Backend) writeIntent(ctx context.Context, keyID string, record []byte) (bool, error) {
	intentKey := deleteIntentPath(keyID)
	current, err := b.readOptional(ctx, intentKey)
	if err != nil {
		return false, &errs.Wrapped{Msg: "failed to read the key deletion marker", Err: err}
	}
	if bytes.Equal(current, record) {
		return true, nil
	}
	if current == nil {
		stored, err := b.storage.PutIfAbsent(ctx, intentKey, record)
		if err != nil {
			return false, &errs.Wrapped{Msg: "failed to record the key deletion", Err: err}
		}
		return stored, nil
	}
	stillStored, err := b.readOptional(ctx, metadataPath(keyID))
	if err != nil {
		return false, &errs.Wrapped{Msg: "failed to read key metadata", Err: err}
	}
	if !bytes.Equal(stillStored, record) {
		return false, nil
	}
	if cas, ok := b.storage.(storage.CompareAndSwapper); ok {
		swapped, _, err := cas.CompareAndSwap(ctx, intentKey, current, record)
		if !errors.Is(err, storage.ErrCompareAndSwapUnsupported) {
			if err != nil {
				return false, &errs.Wrapped{Msg: "failed to record the key deletion", Err: err}
			}
			return swapped, nil
		}
	}
	if err := b.storage.Put(ctx, intentKey, record); err != nil {
		return false, &errs.Wrapped{Msg: "failed to record the key deletion", Err: err}
	}
	return true, nil
}

// holdsKeyBlob reports whether keyID's key blob is still data. A read failure
// counts as yes.
func (b *PKCS8Backend) holdsKeyBlob(ctx context.Context, keyID string, data []byte) bool {
	stored, err := storage.GetKey(ctx, b.storage, keyID)
	if err != nil {
		return !errors.Is(err, storage.ErrNotFound)
	}
	return bytes.Equal(stored, data)
}

// removeKeyBlob removes keyID's key blob, which held data when DeleteKey read
// it (nil when there was none).
//
// The removal is guarded on the bytes read, the same way the record's is. A
// blob that no longer holds them was removed by a concurrent delete of the
// same key, and any blob there now belongs to a key created since, which is
// left whole; the delete counts as done either way. A blob that was absent
// when read is left alone for the same reason: the guard is then nil, which
// storage.CompareAndDeleter compares as an empty value, and a key blob is
// never empty.
//
// A store without the guarded removal gets a plain one, whatever was read:
// on such a store removeRecord may have removed the record of a key created
// meanwhile, and that key is then removed whole rather than left without its
// record. A missing blob is then reported as storage.ErrNotFound.
func (b *PKCS8Backend) removeKeyBlob(ctx context.Context, keyID string, data []byte) error {
	_, guarded, err := b.compareAndDelete(ctx, storage.KeyPath(keyID), data)
	if !guarded {
		err = storage.DeleteKey(ctx, b.storage, keyID)
		if errors.Is(err, storage.ErrNotFound) {
			return err
		}
	}
	if err != nil {
		return &errs.Wrapped{Msg: "failed to delete key", Err: err}
	}
	return nil
}

// rollbackKeyBlob removes the key blob a failed GenerateKey stored, only while
// it still holds that call's data. A blob already gone, or one another
// instance stored under the identifier since, leaves nothing to roll back and
// is no error.
//
// A store without the guarded removal compares and then removes. The plain
// removal removeKeyBlob falls back to is not safe here: this call wrote no
// record, so a key created meanwhile is whole and has to stay whole.
func (b *PKCS8Backend) rollbackKeyBlob(ctx context.Context, keyID string, data []byte) error {
	keyPath := storage.KeyPath(keyID)
	_, guarded, err := b.compareAndDelete(ctx, keyPath, data)
	if guarded {
		return err
	}
	current, err := b.readOptional(ctx, keyPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, data) {
		return nil
	}
	err = storage.DeleteKey(ctx, b.storage, keyID)
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	return err
}

// removeOrphanRecord removes keyID's metadata record when its key blob is
// gone, guarded on the record's bytes, so a key created meanwhile -- whose
// blob is written before its record -- keeps both. A store without the
// guarded removal compares and then removes.
func (b *PKCS8Backend) removeOrphanRecord(ctx context.Context, keyID string) error {
	metaKey := metadataPath(keyID)
	record, err := b.readOptional(ctx, metaKey)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to read key metadata", Err: err}
	}
	if record == nil {
		return nil
	}
	blob, err := b.readOptional(ctx, storage.KeyPath(keyID))
	if err != nil {
		return &errs.Wrapped{Msg: "failed to read key", Err: err}
	}
	if blob != nil {
		return nil
	}
	_, guarded, err := b.compareAndDelete(ctx, metaKey, record)
	if !guarded {
		var current []byte
		current, err = b.readOptional(ctx, metaKey)
		if err == nil && bytes.Equal(current, record) {
			err = b.storage.Delete(ctx, metaKey)
		}
		if errors.Is(err, storage.ErrNotFound) {
			err = nil
		}
	}
	if err != nil {
		return &errs.Wrapped{Msg: "failed to delete key metadata", Err: err}
	}
	return nil
}

// GenerateKey generates a new private key with the given attributes.
// The key is encoded in PKCS#8 format and stored using the KeyStorage.
//
// Supported algorithms:
//   - RSA: Requires RSAAttributes with KeySize (minimum 2048 bits)
//   - ECDSA: Requires ECCAttributes with Curve (P-256, P-384, P-521)
//   - Ed25519: No additional attributes required
//
// X25519 keys are supported via CustomKeyAlgorithm when X25519Attributes are present.
//
// If attrs.Password is provided, the key will be encrypted using PKCS#8 encryption.
func (b *PKCS8Backend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	// Refuse early on a closed backend, then generate and encode without
	// holding b.mu: an RSA-4096 generation (and the PBKDF2 of a password
	// encoding) can take seconds, and holding the exclusive lock across it
	// stalled every other generate and every GetKey/Sign/Decrypt behind it
	// (#2948). Neither step reads shared state: allowPlaintext is fixed at
	// construction.
	if b.isClosed() {
		return nil, ErrStorageClosed
	}

	if err := attrs.Validate(); err != nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: fmt.Sprintf("%v", err)}
	}

	if err := refuseQuantum(attrs); err != nil {
		return nil, err
	}

	keyID := attrs.ID()

	// Generate key based on algorithm
	var privateKey crypto.PrivateKey
	var err error

	// Check for X25519 key agreement key
	if attrs.X25519Attributes != nil {
		privateKey, err = b.generateX25519Key()
	} else {
		switch attrs.KeyAlgorithm {
		case x509.RSA:
			privateKey, err = b.generateRSAKey(attrs.RSAAttributes)
		case x509.ECDSA:
			privateKey, err = b.generateECDSAKey(attrs.ECCAttributes)
		case x509.Ed25519:
			privateKey, err = b.generateEd25519Key()
		default:
			return nil, &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: attrs.KeyAlgorithm.String()}
		}
	}

	if err != nil {
		return nil, &errs.Wrapped{Msg: "key generation failed", Err: err}
	}

	keyData, err := b.encodeKey(privateKey, attrs.Password)
	if err != nil {
		return nil, err
	}

	if b.afterGenerate != nil {
		b.afterGenerate(attrs)
	}

	// b.mu serializes the store+metadata sequence within this process and
	// guards b.closed. It is not the uniqueness mechanism: the authoritative
	// key-ID uniqueness guard is the storage layer's atomic PutIfAbsent
	// (storage.SaveKeyIfAbsent), which a replicated/clustered Backend makes
	// linearizable across nodes — something an in-process lock cannot do.
	b.mu.Lock()
	defer b.mu.Unlock()
	defer lockStore(b.storage)()

	// A Close that ran while the key was being generated wins: nothing is
	// stored.
	if b.closed {
		return nil, ErrStorageClosed
	}

	// Store the key atomically only if its ID is unused. The PutIfAbsent
	// result is the authoritative uniqueness decision.
	stored, err := storage.SaveKeyIfAbsent(ctx, b.storage, keyID, keyData)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to store key", Err: err}
	}
	if !stored {
		return nil, &errs.Detail{Err: backend.ErrKeyAlreadyExists, Detail: keyID}
	}

	// Store the metadata record. It carries the attributes the key identifier
	// cannot unambiguously encode -- the tenant above all -- so it is written
	// in the same operation as the key material and rolled back with it.
	metadataBytes, err := json.Marshal(newKeyMetadata(attrs))
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}
	metaKey := metadataPath(keyID)
	published, err := b.publishRecord(ctx, keyID, keyData, metadataBytes)
	if err != nil {
		// Roll back the key blob so a failed generation does not leave an
		// orphaned key that blocks regenerating under the same ID.
		if delErr := b.rollbackKeyBlob(ctx, keyID, keyData); delErr != nil {
			return nil, &errs.Affix{Prefix: "failed to store metadata: ", Err: err, Suffix: fmt.Sprintf(" (rollback of key %s also failed: %v)", keyID, delErr)}
		}
		return nil, &errs.Wrapped{Msg: "failed to store metadata", Err: err}
	}

	// A delete on another instance sharing the store can land between the
	// key blob and the record writes: it finds the blob with no record yet
	// and removes it, and the record written after would outlive the key.
	// publishRecord writes no record once the blob is no longer this key's,
	// and none over a record another key wrote; when the blob goes between
	// its check and its write, the record goes again here, guarded
	// on its own bytes (the nonce makes them this write's alone) so that a
	// record a later key wrote stays. Without the guarded removal it is left
	// for the next listing or DeleteKey of the identifier, which finishes it.
	// A guarded record write that lost to another writer is handled the same
	// way, its key blob removed guarded on this key's own bytes. Either way
	// the key this call generated is not the one stored, so the call fails:
	// a caller must not use a key the backend cannot sign with.
	if !published || !b.holdsKeyBlob(ctx, keyID, keyData) {
		if _, _, err := b.compareAndDelete(ctx, metaKey, metadataBytes); err != nil {
			slog.Warn("pkcs8: metadata record of a concurrently deleted key left for the next listing or delete",
				"keyID", keyID, "error", err)
		}
		if _, _, err := b.compareAndDelete(ctx, storage.KeyPath(keyID), keyData); err != nil {
			slog.Warn("pkcs8: key blob of a generation that lost its record left for the next delete",
				"keyID", keyID, "error", err)
		}
		return nil, &errs.Wrapped{
			Msg: "the generated key was deleted or replaced while it was stored",
			Err: &errs.Detail{Err: backend.ErrKeyNotFound, Detail: keyID},
		}
	}

	return privateKey, nil
}

// publishRecord writes keyID's metadata record, record, for the key blob
// keyData GenerateKey stored, and only while that blob is the stored one: a
// delete on another instance sharing the store may have removed it, and
// another key may have been created under the identifier since. The write
// is guarded on the record read before the blob check -- created when there
// was none, swapped when there was one -- so a record the replacement wrote
// in between stays its own; the key whose blob is gone publishes nothing. A
// store without the guarded swap gets a plain write over a record that was
// there before. It reports whether the record was written; GenerateKey fails
// when it was not.
func (b *PKCS8Backend) publishRecord(ctx context.Context, keyID string, keyData, record []byte) (bool, error) {
	metaKey := metadataPath(keyID)
	prior, err := b.readOptional(ctx, metaKey)
	if err != nil {
		return false, err
	}
	if !b.holdsKeyBlob(ctx, keyID, keyData) {
		return false, nil
	}
	if prior == nil {
		return b.storage.PutIfAbsent(ctx, metaKey, record)
	}
	if cas, ok := b.storage.(storage.CompareAndSwapper); ok {
		swapped, _, err := cas.CompareAndSwap(ctx, metaKey, prior, record)
		if !errors.Is(err, storage.ErrCompareAndSwapUnsupported) {
			return swapped, err
		}
	}
	return true, b.storage.Put(ctx, metaKey, record)
}

// isClosed reports b.closed under the read lock.
func (b *PKCS8Backend) isClosed() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.closed
}

// GetKey retrieves an existing private key by its attributes.
// Returns an error if the key does not exist.
func (b *PKCS8Backend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	keyData, err := b.loadKeyData(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Decode the key outside b.mu: decoding a password-encrypted key runs
	// PBKDF2, and decodeKey reads no shared state (allowPlaintext is fixed at
	// construction). Holding the read lock across it made a waiting
	// GenerateKey, and every reader queued behind that writer, wait out the
	// KDF (#2948).
	privateKey, err := b.decodeKey(keyData, attrs.Password)
	if err != nil {
		return nil, err
	}

	return privateKey, nil
}

// loadKeyData reads the stored key blob for attrs under the read lock, which
// guards b.closed and keeps Close from closing the storage mid-read.
func (b *PKCS8Backend) loadKeyData(ctx context.Context, attrs *types.KeyAttributes) ([]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return nil, ErrStorageClosed
	}

	if err := attrs.Validate(); err != nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: fmt.Sprintf("%v", err)}
	}

	keyID := attrs.ID()
	keyData, err := storage.GetKey(ctx, b.storage, keyID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: keyID}
		}
		return nil, &errs.Wrapped{Msg: "failed to retrieve key", Err: err}
	}
	return keyData, nil
}

// DeleteKey removes a key identified by its attributes.
// Returns ErrKeyNotFound when neither the key nor a metadata record or
// delete-intent marker left by an interrupted delete exists.
func (b *PKCS8Backend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	defer lockStore(b.storage)()
	if b.closed {
		return ErrStorageClosed
	}

	if err := attrs.Validate(); err != nil {
		return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: fmt.Sprintf("%v", err)}
	}
	return b.deleteKey(ctx, attrs.ID(), false)
}

// deleteKey removes keyID's key blob, metadata record and delete-intent
// marker. The caller holds b.mu and the store's lock (see lockStore). With
// remnantOnly it finishes only a key whose blob is gone (see
// finishInterruptedDeletes) and leaves a key with a blob whole.
func (b *PKCS8Backend) deleteKey(ctx context.Context, keyID string, remnantOnly bool) error {
	// The store offers no atomic batch, so the delete goes in an order that
	// leaves what is left of the key listed under its tenant wherever it
	// stops -- ListKeys lists it while its key blob remains, and finishes the
	// delete once the blob is gone (see finishInterruptedDeletes):
	//  1. a delete-intent marker holding a copy of the record is written (see
	//     writeIntent); ListKeys reads it in place of a missing record.
	//  2. the record is removed (see removeRecord).
	//  3. the key blob is removed (see removeKeyBlob).
	//  4. the marker is removed (see removeIntent).
	// A delete that stops after step 1 leaves the marker, and the next
	// DeleteKey of the key -- a retry, or a purge -- finds it in place of the
	// record and finishes from step 3. Nothing is put back after a failure.
	//
	// The record is read before the key blob: a key created after the record
	// read carries a record of its own, which step 2 then leaves in place,
	// and steps 2 and 3 are both guarded on the bytes read here, so a key
	// created under the identifier after either read is left whole.
	record, err := b.readOptional(ctx, metadataPath(keyID))
	if err != nil {
		return &errs.Wrapped{Msg: "failed to read key metadata", Err: err}
	}
	intent := record
	if record == nil {
		intent, err = b.readOptional(ctx, deleteIntentPath(keyID))
		if err != nil {
			return &errs.Wrapped{Msg: "failed to read the key deletion marker", Err: err}
		}
	}
	blob, err := b.readOptional(ctx, storage.KeyPath(keyID))
	if err != nil {
		return &errs.Wrapped{Msg: "failed to read key", Err: err}
	}
	if record == nil && intent == nil && blob == nil {
		return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: keyID}
	}
	// A remnant has no key blob; finishing one never removes a key whose blob
	// is there now -- one created since the remnant was listed.
	if remnantOnly && blob != nil {
		return nil
	}

	if record != nil {
		ours, err := b.writeIntent(ctx, keyID, record)
		if err != nil || !ours {
			return err
		}
		proceed, err := b.removeRecord(ctx, keyID, record)
		if err != nil || !proceed {
			return err
		}
	}

	switch err := b.removeKeyBlob(ctx, keyID, blob); {
	case err == nil:
	case errors.Is(err, storage.ErrNotFound):
		if intent == nil {
			return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: keyID}
		}
	default:
		// The marker stays, so the key stays listed under its tenant.
		return err
	}
	// A key another instance created between the record read and the key
	// blob read had its blob removed above with no record seen to remove;
	// its record, written after its blob, is removed here once the blob is
	// gone, before the marker goes.
	if err := b.removeOrphanRecord(ctx, keyID); err != nil {
		return err
	}
	if intent == nil {
		return nil
	}
	return b.removeIntent(ctx, keyID, intent)
}

// storageKeyID holds the attribute segments recovered from a stored key
// identifier.
type storageKeyID struct {
	TenantID  string
	Partition string
	StoreType string
	KeyType   string
	CN        string
	Algorithm string
}

// parseStorageKeyID splits a stored key identifier into the attributes
// types.KeyAttributes.ID() encoded into it.
//
// The identifier is [tenant:][partition:]storetype:keytype:cn:algorithm, so
// the segment count tells all but one thing:
//
//	4 segments: neither tenant nor partition.
//	5 segments: one of the two is present, and the string does not say which.
//	6 segments: both, in that order.
//
// The five-segment case is read as a partition, which is how it was read
// before tenants existed and therefore what every key written back then
// means. That is the only case a caller must not rely on: ListKeys overlays
// the persisted metadata record, which states the tenant outright, and only
// falls back to this reading for keys that have no record.
//
// Note that the ambiguity is confined to the leading segment. Store type, key
// type, common name and algorithm sit at the same offsets from the end under
// either reading, so those four are recovered correctly regardless.
func parseStorageKeyID(id string) storageKeyID {
	parts := strings.Split(id, ":")

	switch {
	case len(parts) == 4:
		return storageKeyID{
			StoreType: parts[0],
			KeyType:   parts[1],
			CN:        parts[2],
			Algorithm: parts[3],
		}
	case len(parts) == 5:
		return storageKeyID{
			Partition: parts[0],
			StoreType: parts[1],
			KeyType:   parts[2],
			CN:        parts[3],
			Algorithm: parts[4],
		}
	case len(parts) >= 6:
		return storageKeyID{
			TenantID:  parts[0],
			Partition: parts[1],
			StoreType: parts[2],
			KeyType:   parts[3],
			CN:        strings.Join(parts[4:len(parts)-1], ":"),
			Algorithm: parts[len(parts)-1],
		}
	default:
		// Not an identifier this package produced. Treat the whole string as
		// a common name and apply the same defaults as before.
		return storageKeyID{
			StoreType: "pkcs8",
			KeyType:   "tls",
			CN:        id,
			Algorithm: "rsa",
		}
	}
}

// ListKeys returns attributes for all keys managed by this backend.
// Returns an empty slice if no keys exist.
//
// Attributes are recovered from the stored key identifier and from the
// metadata record persisted next to the key material. The record is
// authoritative for the tenant and the partition, which the identifier cannot
// distinguish from one another; see keyMetadata and parseStorageKeyID.
//
// Recovering the tenant is what makes a tenant-scoped view of this backend
// work at all: that view filters this listing on
// types.KeyAttributes.TenantID, and callers resolve a key by matching a common
// name against the result. While the tenant was dropped here, every key
// reported no owner, so a tenant saw an empty listing and could not resolve
// even its own keys.
func (b *PKCS8Backend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	b.finishInterruptedDeletes(ctx)

	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return nil, ErrStorageClosed
	}

	keyIDs, err := storage.ListKeys(ctx, b.storage)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to list keys", Err: err}
	}

	return b.listAttributes(ctx, keyIDs)
}

// deletionRemnants returns the identifiers of what an interrupted delete or
// an older version of this package left of a key whose key blob is gone: a
// delete-intent marker or a metadata record with no key blob. They are no
// keys -- nothing can sign with them or have its deletion cancelled -- and
// finishInterruptedDeletes removes them. Records another provider sharing
// the store writes (storage.MetadataPath's "meta/{id}.json") and records of
// symmetric and quantum keys are none of this package's. The caller holds
// b.mu.
func (b *PKCS8Backend) deletionRemnants(ctx context.Context) ([]string, error) {
	// Markers and records are listed before the key blobs. GenerateKey
	// writes a key's blob before its record, so a record listed here whose
	// key is being created has its blob in the later key listing, and is no
	// remnant.
	var candidates []string
	for _, prefix := range []string{deleteIntentPath(""), metadataPath("")} {
		listed, err := b.storage.List(ctx, prefix)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "failed to list " + prefix, Err: err}
		}
		for _, path := range listed {
			id := strings.TrimPrefix(path, prefix)
			if isPKCS8StorageKeyID(id) {
				candidates = append(candidates, path)
			}
		}
	}
	keyIDs, err := storage.ListKeys(ctx, b.storage)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to list keys", Err: err}
	}
	seen := make(map[string]bool, len(keyIDs)+len(candidates))
	for _, id := range keyIDs {
		seen[id] = true
	}
	var remnants []string
	for _, path := range candidates {
		id, isRecord := strings.CutPrefix(path, metadataPath(""))
		if !isRecord {
			id = strings.TrimPrefix(path, deleteIntentPath(""))
		}
		if seen[id] {
			continue
		}
		if isRecord {
			// A record this package did not write is none of its own. Only
			// the record of a key without a blob is read here, so a sweep
			// that finds nothing to finish reads none (#4159).
			if md, err := b.loadKeyMetadata(ctx, id, path); err != nil || md == nil {
				continue
			}
		}
		seen[id] = true
		remnants = append(remnants, id)
	}
	return remnants, nil
}

// isPKCS8StorageKeyID reports whether id is an identifier this package
// writes -- colon-separated, with every part set, not a "meta/{id}.json"
// record of another provider -- of a key it lists (see isAsymmetricKeyID).
func isPKCS8StorageKeyID(id string) bool {
	if strings.HasSuffix(id, ".json") {
		return false
	}
	parts := strings.Split(id, ":")
	if len(parts) < 4 || slices.Contains(parts, "") {
		return false
	}
	return isAsymmetricKeyID(id)
}

// isAsymmetricKeyID reports whether id names a key this package lists: not a
// symmetric or a quantum key, which their own providers keep.
func isAsymmetricKeyID(id string) bool {
	parsed := parseStorageKeyID(id)
	if strings.EqualFold(parsed.KeyType, "secret") {
		return false
	}
	quantumAlgo := types.QuantumAlgorithm(strings.ToUpper(parsed.Algorithm))
	return !quantumAlgo.IsSignature() && !quantumAlgo.IsKEM()
}

// finishInterruptedDeletes finishes the delete of every key an interrupted
// delete left without its key blob (see deletionRemnants), so that what is
// left of a deleted key -- the record or marker that still names its tenant
// -- does not outlive it. ListKeys runs it first: a purge lists the key's
// versions before it removes them and the key's policy, so it never drops a
// policy while a remnant of any version is left, and a remnant that one
// listing could not remove is removed by the next. The cleanup is
// best-effort: a remnant it cannot list, read or remove is logged and left
// for the next listing, and the listing goes on, so one bad entry -- or a
// store this backend may only read -- fails no listing. It removes no key
// blob: a remnant has none, and a blob there now is a key created since.
func (b *PKCS8Backend) finishInterruptedDeletes(ctx context.Context) {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return
	}
	remnants, err := b.deletionRemnants(ctx)
	b.mu.RUnlock()
	if err != nil {
		slog.Warn("pkcs8: deletion remnants not listed; left for the next listing", "error", err)
		return
	}
	if len(remnants) == 0 {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	defer lockStore(b.storage)()
	if b.closed {
		return
	}
	// Listed again under the locks: a delete that was running when the first
	// listing ran has finished since.
	if remnants, err = b.deletionRemnants(ctx); err != nil {
		slog.Warn("pkcs8: deletion remnants not listed; left for the next listing", "error", err)
		return
	}
	for _, id := range remnants {
		if err := b.deleteKey(ctx, id, true); err != nil && !errors.Is(err, backend.ErrKeyNotFound) {
			slog.Warn("pkcs8: deletion remnant left for the next listing", "keyID", id, "error", err)
		}
	}
}

// listAttributes builds the attributes of each identifier in keyIDs, from
// the identifier and the persisted record or, when the record is gone, the
// copy a delete-intent marker holds. Symmetric and quantum keys are left out.
func (b *PKCS8Backend) listAttributes(ctx context.Context, keyIDs []string) ([]*types.KeyAttributes, error) {
	attrs := make([]*types.KeyAttributes, 0, len(keyIDs))
	var records map[string][]byte
	for _, id := range keyIDs {
		parsed := parseStorageKeyID(id)

		// Skip symmetric keys - they are handled by the symmetric backend
		if strings.EqualFold(parsed.KeyType, "secret") {
			continue
		}

		// Skip quantum keys - they are handled by the quantum backend
		algoLower := strings.ToLower(parsed.Algorithm)
		quantumAlgo := types.QuantumAlgorithm(strings.ToUpper(parsed.Algorithm))
		if quantumAlgo.IsSignature() || quantumAlgo.IsKEM() {
			continue
		}

		attr := &types.KeyAttributes{
			CN:        parsed.CN,
			KeyType:   types.ParseKeyType(parsed.KeyType),
			StoreType: types.ParseStoreType(parsed.StoreType),
			TenantID:  parsed.TenantID,
			Partition: types.Partition(parsed.Partition),
		}

		// Parse key algorithm
		switch algoLower {
		case "rsa":
			attr.KeyAlgorithm = x509.RSA
			attr.RSAAttributes = &types.RSAAttributes{KeySize: 2048} // Default
		case "ecdsa":
			attr.KeyAlgorithm = x509.ECDSA
			curve, err := types.ParseCurve("P-256") // Default curve
			if err != nil {
				return nil, &errs.Wrapped{Msg: "failed to resolve default curve", Err: err}
			}
			attr.ECCAttributes = &types.ECCAttributes{Curve: curve}
		case "ed25519":
			attr.KeyAlgorithm = x509.Ed25519
		case "x25519":
			// An X25519 agreement key is declared by X25519Attributes with
			// KeyAlgorithm left unset: that is the shape GenerateKey accepts
			// and the software backend's validateKeyType requires on
			// re-import (#154). It used to fall through to the RSA default
			// below and be listed as RSA-2048.
			attr.X25519Attributes = &types.X25519Attributes{}
		default:
			// An algorithm this backend does not produce is reported as
			// unknown: KeyAlgorithm stays UnknownPublicKeyAlgorithm and no
			// algorithm attributes are attached. Renaming it to RSA-2048, as
			// the defaults block once did, told a caller the key was
			// something it is not, and every re-import driven off the
			// listing then failed for the wrong reason (#154).
		}

		// Ensure we have valid defaults
		if attr.KeyType == 0 {
			attr.KeyType = types.KeyTypeTLS
		}
		if attr.StoreType == "" {
			attr.StoreType = types.StoreSoftware
		}

		// Overlay the persisted record. It is authoritative for the tenant and
		// the partition, which the identifier's own parse cannot distinguish
		// from each other; a key with no readable record keeps whatever the
		// identifier parse produced.
		if records == nil {
			records = b.scanKeyMetadata(ctx)
		}
		metadata, err := b.listedKeyMetadata(ctx, id, records)
		if err != nil {
			return nil, err
		}
		if metadata == nil {
			// A delete that removed the record and stopped before it finished
			// left its marker: the key stays under its tenant until the next
			// DeleteKey finishes it.
			metadata, err = b.loadKeyMetadata(ctx, id, deleteIntentPath(id))
			if err != nil {
				return nil, err
			}
		}
		if metadata != nil {
			attr.Exportable = metadata.Exportable
			attr.TenantID = metadata.TenantID
			attr.Partition = types.Partition(metadata.Partition)
			if metadata.Hash != 0 {
				attr.Hash = crypto.Hash(metadata.Hash)
			}
		}
		attr.KeyOrigin = resolveKeyOrigin(metadata)

		// AttestLevel needs no metadata round trip, unlike KeyOrigin: this
		// backend encodes every key as PKCS#8, which is software cryptography
		// by construction — there is no PKCS#8 record that could describe a
		// hardware-resident key, so the answer is the same for a key written
		// before this field existed as for one written after. A caller that
		// stamped a different value in memory before GenerateKey/ImportKey
		// wrote it (there should be none — see PIVKeyGenerator.AttestLevel,
		// which classifies this backend as software for exactly this reason)
		// is corrected here rather than trusted, the same way GenerateKey does
		// not accept a caller-supplied KeyOrigin.
		attr.AttestLevel = types.AttestLevelSoftware

		attrs = append(attrs, attr)
	}

	return attrs, nil
}

// Signer returns a crypto.Signer for the key identified by attrs.
// This allows the key to be used for signing operations without
// exposing the private key material.
func (b *PKCS8Backend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	key, err := b.GetKey(ctx, attrs)
	if err != nil {
		return nil, err
	}

	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, ErrKeyNotSigner
	}

	return signer, nil
}

// Decrypter returns a crypto.Decrypter for the key identified by attrs.
// This allows the key to be used for decryption operations without
// exposing the private key material.
func (b *PKCS8Backend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	key, err := b.GetKey(ctx, attrs)
	if err != nil {
		return nil, err
	}

	decrypter, ok := key.(crypto.Decrypter)
	if !ok {
		return nil, ErrKeyNotDecrypter
	}

	return decrypter, nil
}

// Close releases any resources held by the backend.
// After calling Close, the backend should not be used.
func (b *PKCS8Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return nil
	}

	b.closed = true
	return b.storage.Close()
}

// generateRSAKey generates a new RSA private key.
func (b *PKCS8Backend) generateRSAKey(attrs *types.RSAAttributes) (*rsa.PrivateKey, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "RSA attributes are required"}
	}

	// types.ValidateRSAKeySize is the one place the project's RSA modulus
	// floor and ceiling are written down; a local "< 2048" check here had no
	// ceiling at all, so a caller-supplied size (e.g. 65536) reached
	// rsa.GenerateKey uncancellably and pinned a CPU core for minutes to
	// hours (go-xkms#1260).
	if err := types.ValidateRSAKeySize(attrs.KeySize); err != nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: err.Error()}
	}

	return rsa.GenerateKey(rand.Reader, attrs.KeySize)
}

// generateECDSAKey generates a new ECDSA private key.
func (b *PKCS8Backend) generateECDSAKey(attrs *types.ECCAttributes) (*ecdsa.PrivateKey, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "ECC attributes are required"}
	}

	if attrs.Curve == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "curve is required"}
	}

	return ecdsa.GenerateKey(attrs.Curve, rand.Reader)
}

// generateEd25519Key generates a new Ed25519 private key.
func (b *PKCS8Backend) generateEd25519Key() (ed25519.PrivateKey, error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	return privateKey, err
}

// generateX25519Key generates a new X25519 private key for key agreement.
func (b *PKCS8Backend) generateX25519Key() (crypto.PrivateKey, error) {
	ka := x25519.New()
	keyPair, err := ka.GenerateKey()
	if err != nil {
		return nil, &errs.Wrapped{Msg: "X25519 key generation failed", Err: err}
	}

	// Wrap the X25519 private key to implement crypto.PrivateKey
	wrappedKey, err := x25519.NewPrivateKeyStorage(keyPair.PrivateKey)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to wrap X25519 private key", Err: err}
	}

	return wrappedKey, nil
}

// encodeKey encodes a private key in PKCS#8 format. When password is non-empty
// the encrypted-PKCS#8 form is produced; otherwise the unencrypted form is
// used. X25519 wrapped keys are unwrapped to their raw ecdh.PrivateKey before
// encoding. It performs no storage I/O.
func (b *PKCS8Backend) encodeKey(privateKey crypto.PrivateKey, password types.Password) ([]byte, error) {
	// Unwrap X25519 wrapped key if needed
	actualPrivateKey := privateKey
	if wrapped, ok := privateKey.(*x25519.PrivateKeyStorage); ok {
		// For X25519, store the raw ecdh.PrivateKey
		actualPrivateKey = wrapped.PrivateKey()
	}

	// Get password bytes if provided
	var passwordBytes []byte
	if password != nil {
		passwordBytes = password.Bytes()
	}
	// Bytes returns a copy this function owns; wipe it on every return.
	defer func() { clear(passwordBytes) }()

	// Encode the key
	if len(passwordBytes) > 0 {
		// Encrypted PKCS#8
		keyData, err := pkcs8.MarshalPrivateKey(actualPrivateKey, passwordBytes, encoding.PKCS8EncryptOpts)
		if err != nil {
			return nil, &errs.Detail{Err: ErrKeyEncodingFailed, Detail: fmt.Sprintf("%v", err)}
		}
		return keyData, nil
	}

	// Fail-closed: refuse unencrypted persistence unless explicitly opted in.
	// This protects CA signing keys and any other sensitive material that has
	// not been given a password. Callers that intentionally want plaintext
	// storage (e.g., ephemeral test backends, volume-encrypted deployments)
	// must set AllowPlaintextKeys: true in Config.
	if !b.allowPlaintext {
		return nil, ErrPlaintextKeyNotAllowed
	}

	// Unencrypted PKCS#8 — AllowPlaintextKeys is explicitly true.
	keyData, err := x509.MarshalPKCS8PrivateKey(actualPrivateKey)
	if err != nil {
		return nil, &errs.Detail{Err: ErrKeyEncodingFailed, Detail: fmt.Sprintf("%v", err)}
	}
	return keyData, nil
}

// decodeKey decodes a PKCS#8 encoded private key.
// X25519 keys are automatically wrapped in PrivateKeyStorage for consistency.
func (b *PKCS8Backend) decodeKey(keyData []byte, password types.Password) (crypto.PrivateKey, error) {
	var passwordBytes []byte
	var err error

	if password != nil {
		passwordBytes = password.Bytes()
	}
	// Bytes returns a copy this function owns; wipe it on every return.
	defer func() { clear(passwordBytes) }()

	var privateKey crypto.PrivateKey

	// Try encrypted PKCS#8 if password provided
	if len(passwordBytes) > 0 {
		privateKey, err = pkcs8.ParsePKCS8PrivateKey(keyData, passwordBytes)
		if err != nil {
			// A key written as plaintext before its password was configured
			// still loads where plaintext keys are allowed. A fail-closed
			// backend never falls back: a plaintext key in its storage is
			// refused, not trusted.
			plain, plainErr := x509.ParsePKCS8PrivateKey(keyData)
			if !b.allowPlaintext || plainErr != nil {
				return nil, &errs.Detail{Err: ErrKeyDecodingFailed, Detail: fmt.Sprintf("%v", err)}
			}
			privateKey = plain
		}
	} else {
		// Try unencrypted PKCS#8
		privateKey, err = x509.ParsePKCS8PrivateKey(keyData)
		if err != nil {
			// If a password interface was provided but returned empty/nil, and
			// unencrypted parsing failed, this likely means password retrieval
			// failed (e.g., TPM unseal error) and the key is actually encrypted.
			if password != nil {
				return nil, &errs.Detail{Err: ErrKeyDecodingFailed, Detail: fmt.Sprintf("unencrypted parsing failed and password retrieval returned empty (possible TPM unseal failure or key is encrypted): %v", err)}
			}
			return nil, &errs.Detail{Err: ErrKeyDecodingFailed, Detail: fmt.Sprintf("%v", err)}
		}
	}

	// Wrap X25519 keys for consistency
	if ecdhPrivKey, ok := privateKey.(*ecdh.PrivateKey); ok {
		if ecdhPrivKey.Curve() == ecdh.X25519() {
			wrapped, err := x25519.NewPrivateKeyStorage(ecdhPrivKey)
			if err != nil {
				return nil, &errs.Wrapped{Msg: "failed to wrap X25519 key", Err: err}
			}
			return wrapped, nil
		}
	}

	return privateKey, nil
}

// Public returns the public key corresponding to the private key.
// This is a helper method for signing operations.
func (b *PKCS8Backend) Public(ctx context.Context, attrs *types.KeyAttributes) (crypto.PublicKey, error) {
	key, err := b.GetKey(ctx, attrs)
	if err != nil {
		return nil, err
	}

	switch k := key.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey, nil
	case *ecdsa.PrivateKey:
		return &k.PublicKey, nil
	case ed25519.PrivateKey:
		return k.Public(), nil
	case *x25519.PrivateKeyStorage:
		return k.Public(), nil
	default:
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("%T", key)}
	}
}

// Sign signs digest with the private key identified by attrs.
// This is a convenience method that wraps Signer().
func (b *PKCS8Backend) Sign(ctx context.Context, attrs *types.KeyAttributes, rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return signer.Sign(rand, digest, opts)
}

// refuseQuantum returns the typed unsupported error when attrs names a
// post-quantum key, which this backend does not hold.
func refuseQuantum(attrs *types.KeyAttributes) error {
	if attrs.QuantumAttributes == nil {
		return nil
	}
	return &errs.Detail{Err: backend.ErrOperationNotSupported, Detail: "the PKCS#8 backend holds no post-quantum key"}
}

// RotateKey rotates/updates a key identified by attrs.
// For PKCS#8 software keys, rotation means generating a new key and replacing the old one.
// Attributes GenerateKey refuses as post-quantum are refused before the old
// key is deleted.
func (b *PKCS8Backend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "attributes cannot be nil"}
	}

	if err := refuseQuantum(attrs); err != nil {
		return err
	}

	// Delete the old key
	if err := b.DeleteKey(ctx, attrs); err != nil && !errors.Is(err, backend.ErrKeyNotFound) {
		return &errs.Wrapped{Msg: "failed to delete old key", Err: err}
	}

	// Generate a new key with the same attributes
	_, err := b.GenerateKey(ctx, attrs)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to generate new key", Err: err}
	}

	return nil
}

// DeriveSharedSecret performs ECDH key agreement between the private key
// identified by attrs and the provided public key.
//
// Supports:
//   - X25519 keys for key agreement (32 bytes)
//   - NIST curves (P-256, P-384, P-521) via ECDSA keys
//
// Both keys must be compatible (same curve).
// The shared secret is the raw output of ECDH - use a KDF to derive encryption keys.
func (b *PKCS8Backend) DeriveSharedSecret(ctx context.Context, attrs *types.KeyAttributes, publicKey crypto.PublicKey) ([]byte, error) {
	// No b.mu here: GetKey takes the read lock for the storage read itself.
	// Holding it across GetKey nested a second RLock, which deadlocks once a
	// GenerateKey is waiting for the write lock, and held it across the KDF
	// and the ECDH.
	if b.isClosed() {
		return nil, ErrStorageClosed
	}

	if attrs == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "attributes cannot be nil"}
	}

	if publicKey == nil {
		return nil, &errs.Message{Msg: "public key cannot be nil"}
	}

	// Get the private key
	privateKey, err := b.GetKey(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Handle different key types
	switch privKey := privateKey.(type) {
	case *x25519.PrivateKeyStorage:
		// X25519 key agreement
		pubKeyStorage, ok := publicKey.(*x25519.PublicKeyStorage)
		if !ok {
			return nil, &errs.Message{Msg: "public key must be X25519 for X25519 private key"}
		}
		ka := x25519.New()
		return ka.DeriveSharedSecret(privKey.PrivateKey(), pubKeyStorage.PublicKey())

	case *ecdsa.PrivateKey:
		// NIST curve ECDH (P-256, P-384, P-521)
		pubKeyECDSA, ok := publicKey.(*ecdsa.PublicKey)
		if !ok {
			return nil, &errs.Message{Msg: "public key must be ECDSA for ECDSA private key"}
		}
		// Use the ECDH package from pkg/crypto/ecdh
		return deriveECDHSharedSecret(privKey, pubKeyECDSA)

	default:
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("%T does not support key agreement", privateKey)}
	}
}

// deriveECDHSharedSecret is a helper that performs ECDH with NIST curves (P-256, P-384, P-521).
func deriveECDHSharedSecret(privateKey *ecdsa.PrivateKey, publicKey *ecdsa.PublicKey) ([]byte, error) {
	// Check that curves match
	if privateKey.Curve != publicKey.Curve {
		return nil, &errs.Message{Msg: fmt.Sprintf("curve mismatch: private key uses %s, public key uses %s", privateKey.Curve.Params().Name, publicKey.Curve.Params().Name)}
	}

	// Use the ecdh package from pkg/crypto/ecdh for NIST curves
	return ecdhpkg.DeriveSharedSecret(privateKey, publicKey)
}

// Verify interface compliance at compile time.
var _ types.KeyProvider = (*PKCS8Backend)(nil)
var _ types.KeyAgreement = (*PKCS8Backend)(nil)

// resolveKeyOrigin returns the key's origin from its persisted record: a
// plain read, with no inference. A record with no origin recorded --
// because it has none at all, or because its key_origin field is empty --
// resolves to types.KeyOriginUnknown, exactly what the zero value means: the
// absence of a claim, not a claim of generation. Every security check that
// consumes this value (see pkg/xkms.refuseUnattestableKey) must fail closed
// on KeyOriginUnknown rather than treat it as safe.
func resolveKeyOrigin(metadata *keyMetadata) types.KeyOrigin {
	if metadata == nil {
		return types.KeyOriginUnknown
	}
	return types.KeyOrigin(metadata.KeyOrigin)
}

// WriteKeyMetadata persists attrs' metadata record for keyID into store.
//
// It exists because key material does not always arrive through this package.
// SoftwareBackend.ImportKey writes the PKCS#8 bytes to the same storage under
// the same identifier but bypasses PKCS8Backend entirely, so an imported key
// had no metadata record at all — and ListKeys, which reads the record, could
// therefore report neither the tenant, the exportability, nor the origin of
// any key that arrived by import. Those are exactly the attributes the
// identifier cannot express, which is why the record exists.
//
// The record's shape and path are this package's, so the writer lives here
// rather than being reimplemented by each caller against a format it would
// have to keep in step.
func WriteKeyMetadata(ctx context.Context, store storage.Backend, keyID string, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return nil
	}
	data, err := json.Marshal(newKeyMetadata(attrs))
	if err != nil {
		return &errs.Wrapped{Msg: "failed to marshal key metadata", Err: err}
	}
	if err := store.Put(ctx, metadataPath(keyID), data); err != nil {
		return &errs.Wrapped{Msg: "failed to store key metadata", Err: err}
	}
	return nil
}
