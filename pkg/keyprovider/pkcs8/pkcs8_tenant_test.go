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
	"context"
	"crypto"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// tenantRSAAttrs builds RSA attributes for cn owned by tenantID.
func tenantRSAAttrs(tenantID, cn string) *types.KeyAttributes {
	attrs := createRSAAttrs(cn, 2048)
	attrs.TenantID = tenantID
	return attrs
}

// publicKeyOf returns the public half of a generated private key so two keys
// can be compared for identity.
func publicKeyOf(t *testing.T, key crypto.PrivateKey) *rsa.PublicKey {
	t.Helper()
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *rsa.PrivateKey, got %T", key)
	}
	return &rsaKey.PublicKey
}

// findByCN returns the single listed attribute whose common name is cn,
// mirroring how the service layer resolves a key ID against a listing.
func findByCN(t *testing.T, attrs []*types.KeyAttributes, cn string) *types.KeyAttributes {
	t.Helper()
	var found *types.KeyAttributes
	for _, attr := range attrs {
		if attr.CN != cn {
			continue
		}
		if found != nil {
			t.Fatalf("common name %q resolves to more than one listed key", cn)
		}
		found = attr
	}
	if found == nil {
		t.Fatalf("common name %q is not in the listing", cn)
	}
	return found
}

// TestListKeys_CrossTenantKeyIdentity is the decisive test for tenant
// scoping. Two tenants generate a key under the identical common name; the
// backend must hold two distinct keys, report each one's owner, and hand each
// tenant back its own key material.
//
// Visibility alone is not the oracle. A listing that reported every key as
// belonging to the asking tenant would also "show" a tenant its key, so the
// assertions are on identity: two stored keys, two owners, two different
// public keys, and each tenant's own material coming back from GetKey.
func TestListKeys_CrossTenantKeyIdentity(t *testing.T) {
	be, _ := createTestBackend(t)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	const sharedCN = "shared-name.com"

	attrsA := tenantRSAAttrs("tenant-a", sharedCN)
	keyA, err := be.GenerateKey(ctx, attrsA)
	if err != nil {
		t.Fatalf("GenerateKey (tenant-a) failed: %v", err)
	}

	attrsB := tenantRSAAttrs("tenant-b", sharedCN)
	keyB, err := be.GenerateKey(ctx, attrsB)
	if err != nil {
		t.Fatalf("GenerateKey (tenant-b) failed: %v", err)
	}

	pubA, pubB := publicKeyOf(t, keyA), publicKeyOf(t, keyB)
	if pubA.Equal(pubB) {
		t.Fatal("the same common name under two tenants produced one key; the tenant is not part of the stored identity")
	}

	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("expected two stored keys, got %d", len(listed))
	}

	owners := map[string]*types.KeyAttributes{}
	for _, attr := range listed {
		if attr.CN != sharedCN {
			t.Fatalf("unexpected common name %q in listing", attr.CN)
		}
		if _, duplicate := owners[attr.TenantID]; duplicate {
			t.Fatalf("two listed keys report the same owner %q", attr.TenantID)
		}
		owners[attr.TenantID] = attr
	}

	listedA, ok := owners["tenant-a"]
	if !ok {
		t.Fatalf("tenant-a's key is not reported as tenant-a's; owners seen: %v", owners)
	}
	listedB, ok := owners["tenant-b"]
	if !ok {
		t.Fatalf("tenant-b's key is not reported as tenant-b's; owners seen: %v", owners)
	}

	// The listed attributes must address the stored keys, which means each one
	// must resolve to its own tenant's material and not the other's.
	gotA, err := be.GetKey(ctx, listedA)
	if err != nil {
		t.Fatalf("GetKey for the listed tenant-a key failed: %v", err)
	}
	if !publicKeyOf(t, gotA).Equal(pubA) {
		t.Error("tenant-a's listed attributes resolved to another tenant's key")
	}

	gotB, err := be.GetKey(ctx, listedB)
	if err != nil {
		t.Fatalf("GetKey for the listed tenant-b key failed: %v", err)
	}
	if !publicKeyOf(t, gotB).Equal(pubB) {
		t.Error("tenant-b's listed attributes resolved to another tenant's key")
	}
}

// TestListKeys_TenantedAndUntenantedSameNameAreDistinct covers the boundary
// between a tenant-scoped key and an untenanted one of the same name: they are
// two keys, and the untenanted one must not be reported as owned.
func TestListKeys_TenantedAndUntenantedSameNameAreDistinct(t *testing.T) {
	be, _ := createTestBackend(t)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	const sharedCN = "tenant-vs-shared.com"

	if _, err := be.GenerateKey(ctx, createRSAAttrs(sharedCN, 2048)); err != nil {
		t.Fatalf("GenerateKey (untenanted) failed: %v", err)
	}
	if _, err := be.GenerateKey(ctx, tenantRSAAttrs("tenant-a", sharedCN)); err != nil {
		t.Fatalf("GenerateKey (tenant-a) failed: %v", err)
	}

	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("expected two stored keys, got %d", len(listed))
	}

	tenants := map[string]int{}
	for _, attr := range listed {
		tenants[attr.TenantID]++
	}
	if tenants[""] != 1 {
		t.Errorf("expected exactly one untenanted key, got %d", tenants[""])
	}
	if tenants["tenant-a"] != 1 {
		t.Errorf("expected exactly one key owned by tenant-a, got %d", tenants["tenant-a"])
	}
}

// TestListKeys_PartitionSurvivesReconstruction proves the partition is
// recovered too. It shares the leading identifier segment with the tenant, so
// a fix that recovered the tenant by assuming the segment is always a tenant
// would silently reassign every partitioned key to a tenant of that name.
func TestListKeys_PartitionSurvivesReconstruction(t *testing.T) {
	be, _ := createTestBackend(t)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	attrs := createRSAAttrs("partitioned.com", 2048)
	attrs.Partition = types.Partition("slot-1")
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("expected one key, got %d", len(listed))
	}
	if got := listed[0].TenantID; got != "" {
		t.Errorf("a partitioned key must report no tenant, got %q", got)
	}
	if got := listed[0].Partition; got != types.Partition("slot-1") {
		t.Errorf("expected partition slot-1, got %q", got)
	}
	if listed[0].ID() != attrs.ID() {
		t.Errorf("reconstructed identifier %q does not address the stored key %q", listed[0].ID(), attrs.ID())
	}
}

// TestListKeys_TenantAndPartitionTogether covers the six-segment identifier,
// where both a tenant and a partition are present and the reading is
// unambiguous even without a metadata record.
func TestListKeys_TenantAndPartitionTogether(t *testing.T) {
	be, _ := createTestBackend(t)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "both.com")
	attrs.Partition = types.Partition("slot-2")
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("expected one key, got %d", len(listed))
	}
	if listed[0].TenantID != "tenant-a" || listed[0].Partition != types.Partition("slot-2") {
		t.Fatalf("expected tenant-a/slot-2, got %q/%q", listed[0].TenantID, listed[0].Partition)
	}
	if listed[0].ID() != attrs.ID() {
		t.Errorf("reconstructed identifier %q does not address the stored key %q", listed[0].ID(), attrs.ID())
	}
}

// TestListKeys_NoMetadataRecordFallsBackToIdentifier covers a key written
// without a metadata record -- every key stored before this package persisted
// one. It must still be listed, and its leading segment must be read the way
// it was read before tenants existed: as a partition.
func TestListKeys_NoMetadataRecordFallsBackToIdentifier(t *testing.T) {
	be, keyStorage := createTestBackend(t)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	if err := storage.SaveKey(ctx, keyStorage, "legacy-slot:sw:tls:legacy.com:rsa", []byte("dummy")); err != nil {
		t.Fatalf("SaveKey failed: %v", err)
	}

	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("expected one key, got %d", len(listed))
	}
	if got := listed[0].TenantID; got != "" {
		t.Errorf("a record-less key must not be attributed to a tenant, got %q", got)
	}
	if got := listed[0].Partition; got != types.Partition("legacy-slot") {
		t.Errorf("expected the leading segment to read as partition legacy-slot, got %q", got)
	}
	if got := listed[0].CN; got != "legacy.com" {
		t.Errorf("expected common name legacy.com, got %q", got)
	}
}

// TestListKeys_OldSchemaMetadataRecordIsRefused proves a record stamped
// with any schema version other than the single one this package supports
// -- including a pre-tenant record with SchemaVersion omitted, which decodes
// as 0 -- is discarded exactly like a corrupt record: there is no
// version-gated interpretation of an old shape. The identifier's own
// reading of the partition stands, and Exportable falls back to its safe
// default rather than trusting the discarded record's claim.
func TestListKeys_OldSchemaMetadataRecordIsRefused(t *testing.T) {
	be, keyStorage := createTestBackend(t)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	const keyID = "legacy-slot:sw:tls:legacy-meta.com:rsa"
	if err := storage.SaveKey(ctx, keyStorage, keyID, []byte("dummy")); err != nil {
		t.Fatalf("SaveKey failed: %v", err)
	}
	oldSchema, err := json.Marshal(map[string]interface{}{
		"cn":            "legacy-meta.com",
		"key_type":      "TLS",
		"store_type":    "sw",
		"key_algorithm": "RSA",
		"exportable":    true,
	})
	if err != nil {
		t.Fatalf("marshal old-schema metadata: %v", err)
	}
	if err := keyStorage.Put(ctx, metadataPath(keyID), oldSchema); err != nil {
		t.Fatalf("Put old-schema metadata failed: %v", err)
	}

	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("expected one key, got %d", len(listed))
	}
	if got := listed[0].Partition; got != types.Partition("legacy-slot") {
		t.Errorf("a discarded old-schema record must not erase the identifier's partition, got %q", got)
	}
	if listed[0].Exportable {
		t.Error("a discarded old-schema record's exportable claim must not be honored")
	}
	if listed[0].KeyOrigin != types.KeyOriginUnknown {
		t.Errorf("a discarded old-schema record must resolve KeyOrigin to unknown, got %q", listed[0].KeyOrigin)
	}
}

// TestListKeys_CorruptMetadataRecordFallsBackToIdentifier proves a record that
// cannot be parsed does not fail or hide the key, and does not fabricate an
// owner for it.
func TestListKeys_CorruptMetadataRecordFallsBackToIdentifier(t *testing.T) {
	be, keyStorage := createTestBackend(t)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "corrupt-meta.com")
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	if err := keyStorage.Put(ctx, metadataPath(attrs.ID()), []byte("{not json")); err != nil {
		t.Fatalf("Put corrupt metadata failed: %v", err)
	}

	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys must not fail on an unreadable metadata record: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("expected the key to remain listed, got %d entries", len(listed))
	}
	if listed[0].Exportable {
		t.Error("an unreadable record must fall back to the non-exportable default")
	}
	if got := findByCN(t, listed, "corrupt-meta.com").Partition; got != types.Partition("tenant-a") {
		// The identifier alone cannot tell a tenant from a partition, which is
		// exactly why the record exists; losing it degrades to the pre-tenant
		// reading rather than to a wrong tenant.
		t.Errorf("expected the fallback reading to treat the leading segment as a partition, got %q", got)
	}
}

// TestDeleteKey_RemovesMetadataRecord proves a deleted key leaves no record
// behind for a later key of the same identifier to inherit an owner or an
// exportable flag from.
func TestDeleteKey_RemovesMetadataRecord(t *testing.T) {
	be, keyStorage := createTestBackend(t)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "deleted.com")
	attrs.Exportable = true
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	if err := be.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey failed: %v", err)
	}

	if _, err := keyStorage.Get(ctx, metadataPath(attrs.ID())); err == nil {
		t.Fatal("the metadata record outlived the key it describes")
	}

	// A new key under the identical identifier must start from the default,
	// not from the deleted key's record.
	replacement := tenantRSAAttrs("tenant-a", "deleted.com")
	if _, err := be.GenerateKey(ctx, replacement); err != nil {
		t.Fatalf("GenerateKey (replacement) failed: %v", err)
	}
	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if findByCN(t, listed, "deleted.com").Exportable {
		t.Error("the replacement key inherited the deleted key's exportable flag")
	}
}

// TestDeleteKey_MetadataDeleteFailurePropagates proves a storage failure while
// removing the record is reported rather than swallowed.
func TestDeleteKey_MetadataDeleteFailurePropagates(t *testing.T) {
	keyStorage := storage.New()
	real, err := NewBackend(&Config{KeyStorage: keyStorage, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend failed: %v", err)
	}
	be := real.(*PKCS8Backend)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "meta-delete-fails.com")
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	// Fail only the metadata delete, so the failure is the record's and not
	// the key blob's.
	be.storage = &metaDeleteFailStorage{Backend: keyStorage}

	if err := be.DeleteKey(ctx, attrs); err == nil {
		t.Fatal("DeleteKey must report a failure to remove the metadata record")
	}
}

// TestDeleteKey_RetryAfterMetadataDeleteFailureLeavesNoRecord: a DeleteKey
// whose metadata removal fails must be completable by a retry. The record must
// not survive the retry, or a later key stored under the same identifier
// without a record of its own is listed with the deleted key's tenant and
// Exportable flag.
func TestDeleteKey_RetryAfterMetadataDeleteFailureLeavesNoRecord(t *testing.T) {
	keyStorage := storage.New()
	real, err := NewBackend(&Config{KeyStorage: keyStorage, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend failed: %v", err)
	}
	be := real.(*PKCS8Backend)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "orphan.com")
	attrs.Exportable = true
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	be.storage = &metaDeleteFailStorage{Backend: keyStorage}
	if err := be.DeleteKey(ctx, attrs); err == nil {
		t.Fatal("DeleteKey must report a failure to remove the metadata record")
	}

	// The store recovers; the caller retries the delete.
	be.storage = keyStorage
	if err := be.DeleteKey(ctx, attrs); err != nil && !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("retried DeleteKey failed: %v", err)
	}
	if _, err := keyStorage.Get(ctx, metadataPath(attrs.ID())); err == nil {
		t.Fatal("the metadata record outlived a retried delete of its key")
	}

	// A key stored under the same identifier with no record of its own (the
	// state of a key written before records existed) must not be listed with
	// the deleted key's attributes.
	if err := storage.SaveKey(ctx, keyStorage, attrs.ID(), []byte("key material")); err != nil {
		t.Fatalf("SaveKey failed: %v", err)
	}
	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if findByCN(t, listed, "orphan.com").Exportable {
		t.Error("a later key under the same identifier inherited the deleted key's exportable flag")
	}
}

// TestDeleteKey_BlobDeleteFailureKeepsTenant: when the key blob cannot be
// removed, the key keeps its metadata record, so it is still listed under its
// tenant, and a retry removes both.
func TestDeleteKey_BlobDeleteFailureKeepsTenant(t *testing.T) {
	keyStorage := storage.New()
	real, err := NewBackend(&Config{KeyStorage: keyStorage, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend failed: %v", err)
	}
	be := real.(*PKCS8Backend)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "blob-delete-fails.com")
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	be.storage = &blobDeleteFailStorage{Backend: keyStorage}
	if err := be.DeleteKey(ctx, attrs); err == nil {
		t.Fatal("DeleteKey must report a failure to remove the key blob")
	}

	// The key is still there, so it must still be found under its tenant: a
	// tenant purge enumerates the listing, and a key listed without its
	// tenant is one the next purge passes over and reports as gone.
	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if got := findByCN(t, listed, "blob-delete-fails.com").TenantID; got != "tenant-a" {
		t.Fatalf("after a failed delete the key is listed under tenant %q, want %q", got, "tenant-a")
	}

	be.storage = keyStorage
	if err := be.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("retried DeleteKey failed: %v", err)
	}
	if _, err := be.GetKey(ctx, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("GetKey after the retried delete: err = %v, want ErrKeyNotFound", err)
	}
	if _, err := keyStorage.Get(ctx, metadataPath(attrs.ID())); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("metadata record after the retried delete: err = %v, want ErrNotFound", err)
	}
}

// TestDeleteKey_RetryClearsRecordOnlyState: a key whose blob is gone but whose
// metadata record remains -- what a delete interrupted between the two
// removals leaves -- is finished by the next DeleteKey, which removes the
// record and reports success.
func TestDeleteKey_RetryClearsRecordOnlyState(t *testing.T) {
	keyStorage := storage.New()
	real, err := NewBackend(&Config{KeyStorage: keyStorage, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend failed: %v", err)
	}
	be := real.(*PKCS8Backend)
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "record-only.com")
	attrs.Exportable = true
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	if err := storage.DeleteKey(ctx, keyStorage, attrs.ID()); err != nil {
		t.Fatalf("removing the key blob: %v", err)
	}

	if err := be.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey of a record-only key: err = %v, want nil", err)
	}
	if _, err := keyStorage.Get(ctx, metadataPath(attrs.ID())); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("metadata record after DeleteKey: err = %v, want ErrNotFound", err)
	}
	if err := be.DeleteKey(ctx, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("DeleteKey with nothing left: err = %v, want ErrKeyNotFound", err)
	}
}

// TestDeleteKey_ConcurrentCreateKeepsItsRecord: a DeleteKey on one backend
// instance that overlaps a GenerateKey of the same identifier on another
// instance sharing the store must not leave a metadata record without its key
// blob, nor a key blob stripped of its record.
func TestDeleteKey_ConcurrentCreateKeepsItsRecord(t *testing.T) {
	for _, tc := range []struct {
		name    string
		present bool
	}{
		{name: "missing key", present: false},
		{name: "existing key", present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyStorage := storage.New()
			newBE := func() *PKCS8Backend {
				real, err := NewBackend(&Config{KeyStorage: keyStorage, AllowPlaintextKeys: true})
				if err != nil {
					t.Fatalf("NewBackend failed: %v", err)
				}
				return real.(*PKCS8Backend)
			}
			deleter, creator := newBE(), newBE()
			defer func() { _ = deleter.Close() }()
			defer func() { _ = creator.Close() }()

			ctx := context.Background()
			attrs := tenantRSAAttrs("tenant-a", "raced.com")
			if tc.present {
				if _, err := deleter.GenerateKey(ctx, attrs); err != nil {
					t.Fatalf("GenerateKey failed: %v", err)
				}
			}

			// The other instance creates the key right after the deleter's
			// first removal, whichever path that is.
			created := false
			deleter.storage = &afterFirstDeleteStorage{Backend: keyStorage, hook: func() {
				_, err := creator.GenerateKey(ctx, attrs)
				created = err == nil
			}}
			_ = deleter.DeleteKey(ctx, attrs)

			_, blobErr := storage.GetKey(ctx, keyStorage, attrs.ID())
			_, recErr := keyStorage.Get(ctx, metadataPath(attrs.ID()))
			blob, rec := blobErr == nil, recErr == nil
			if blob != rec {
				t.Fatalf("key blob present = %v but metadata record present = %v (created by the other instance: %v)", blob, rec, created)
			}
			if blob {
				listed, err := creator.ListKeys(ctx)
				if err != nil {
					t.Fatalf("ListKeys failed: %v", err)
				}
				if got := findByCN(t, listed, "raced.com").TenantID; got != "tenant-a" {
					t.Fatalf("the surviving key is listed under tenant %q, want %q", got, "tenant-a")
				}
			}
		})
	}
}

// raceStorage stands in for a store shared with other backend instances. It
// runs onMetaDelete once, just before the first removal of a metadata record,
// and onMetaRestore once, just before the first PutIfAbsent of a metadata
// record. guarded says whether it offers the guarded (compare-and-delete)
// removal; failBlobDelete fails every key blob delete.
type raceStorage struct {
	storage.Backend
	guarded        bool
	failBlobDelete bool
	onMetaDelete   func()
	onMetaRestore  func()
}

// beforeMetaDelete runs onMetaDelete the first time a record is removed.
func (s *raceStorage) beforeMetaDelete(key string) {
	if strings.HasPrefix(key, "meta/") && s.onMetaDelete != nil {
		hook := s.onMetaDelete
		s.onMetaDelete = nil
		hook()
	}
}

// Delete runs the record hook, fails blob deletes if asked, and delegates.
func (s *raceStorage) Delete(ctx context.Context, key string) error {
	s.beforeMetaDelete(key)
	if s.failBlobDelete && !strings.HasPrefix(key, "meta/") {
		return &errs.Message{Msg: "injected key blob delete failure"}
	}
	return s.Backend.Delete(ctx, key)
}

// CompareAndDelete runs the record hook and delegates when guarded.
func (s *raceStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if !s.guarded {
		return false, storage.ErrCompareAndDeleteUnsupported
	}
	s.beforeMetaDelete(key)
	if s.failBlobDelete && strings.HasPrefix(key, "keys/") {
		return false, &errs.Message{Msg: "injected key blob delete failure"}
	}
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// PutIfAbsent runs the restore hook the first time a record is written back.
func (s *raceStorage) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if strings.HasPrefix(key, "meta/") && s.onMetaRestore != nil {
		hook := s.onMetaRestore
		s.onMetaRestore = nil
		hook()
	}
	return s.Backend.PutIfAbsent(ctx, key, value)
}

// sharedBackends returns n backend instances over one store.
func sharedBackends(t *testing.T, keyStorage storage.Backend, n int) []*PKCS8Backend {
	t.Helper()
	out := make([]*PKCS8Backend, n)
	for i := range out {
		real, err := NewBackend(&Config{KeyStorage: keyStorage, AllowPlaintextKeys: true})
		if err != nil {
			t.Fatalf("NewBackend failed: %v", err)
		}
		be := real.(*PKCS8Backend)
		t.Cleanup(func() { _ = be.Close() })
		out[i] = be
	}
	return out
}

// TestDeleteKey_UnguardedStoreKeepsRacingKeysRecord: on a store without the
// guarded removal, a DeleteKey that overlaps another instance creating a key
// under the same identifier never leaves that key's blob without its record.
func TestDeleteKey_UnguardedStoreKeepsRacingKeysRecord(t *testing.T) {
	for _, tc := range []struct {
		name       string
		recordOnly bool
	}{
		{name: "existing key", recordOnly: false},
		{name: "record left by an interrupted delete", recordOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyStorage := storage.New()
			bes := sharedBackends(t, keyStorage, 2)
			deleter, creator := bes[0], bes[1]
			ctx := context.Background()
			attrs := tenantRSAAttrs("tenant-a", "unguarded-race.com")
			if _, err := deleter.GenerateKey(ctx, attrs); err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			if tc.recordOnly {
				if err := storage.DeleteKey(ctx, keyStorage, attrs.ID()); err != nil {
					t.Fatalf("removing the key blob: %v", err)
				}
			}

			deleter.storage = &raceStorage{Backend: keyStorage, onMetaDelete: func() {
				_, _ = creator.GenerateKey(ctx, attrs)
			}}
			_ = deleter.DeleteKey(ctx, attrs)

			requireKeyPurgeable(t, keyStorage, attrs)
		})
	}
}

// TestDeleteKey_RestoreNeverRecreatesRemovedRecord: a record put back by a
// DeleteKey must not outlive a key another instance deleted meanwhile.
func TestDeleteKey_RestoreNeverRecreatesRemovedRecord(t *testing.T) {
	keyStorage := storage.New()
	bes := sharedBackends(t, keyStorage, 3)
	deleter, creator, other := bes[0], bes[1], bes[2]
	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "restore-race.com")
	if _, err := deleter.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	deleter.storage = &raceStorage{
		Backend:       keyStorage,
		guarded:       true,
		onMetaDelete:  func() { _, _ = creator.GenerateKey(ctx, attrs) },
		onMetaRestore: func() { _ = other.DeleteKey(ctx, attrs) },
	}
	_ = deleter.DeleteKey(ctx, attrs)

	requireKeyPurgeable(t, keyStorage, attrs)
}

// TestDeleteKey_RestoreAfterBlobFailureYieldsToRacingDelete: when the blob
// removal fails, the key stays listed under its tenant, and once another
// instance removes the blob nothing of the key is left behind.
func TestDeleteKey_RestoreAfterBlobFailureYieldsToRacingDelete(t *testing.T) {
	keyStorage := storage.New()
	bes := sharedBackends(t, keyStorage, 2)
	be, other := bes[0], bes[1]
	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "restore-yields.com")
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	be.storage = &raceStorage{Backend: keyStorage, guarded: true, failBlobDelete: true}
	if err := be.DeleteKey(ctx, attrs); err == nil {
		t.Fatal("DeleteKey must report a failure to remove the key blob")
	}
	requireKeyPurgeable(t, keyStorage, attrs)

	if err := other.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey on the other instance failed: %v", err)
	}
	if _, err := storage.GetKey(ctx, keyStorage, attrs.ID()); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("key blob after the other instance's delete: err = %v, want ErrNotFound", err)
	}
	requireKeyPurgeable(t, keyStorage, attrs)
}

// TestDeleteKey_InterruptedDeleteStaysReachableForRetry: a DeleteKey that
// fails part way leaves the key listed under its tenant -- the listing is how
// the service resolves the key it deletes -- so a retry through the service
// finds it and removes both the blob and the record.
func TestDeleteKey_InterruptedDeleteStaysReachableForRetry(t *testing.T) {
	keyStorage := storage.New()
	be := sharedBackends(t, keyStorage, 1)[0]
	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "interrupted.com")
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	be.storage = &metaDeleteFailStorage{Backend: keyStorage}
	if err := be.DeleteKey(ctx, attrs); err == nil {
		t.Fatal("DeleteKey must report a failure to remove the metadata record")
	}
	be.storage = keyStorage

	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	var found *types.KeyAttributes
	for _, k := range listed {
		if k.CN == "interrupted.com" && k.TenantID == "tenant-a" {
			found = k
		}
	}
	if found == nil {
		t.Fatal("after an interrupted delete the key is not listed under its tenant, so a service retry cannot reach it")
	}

	retry := tenantRSAAttrs(found.TenantID, found.CN)
	if err := be.DeleteKey(ctx, retry); err != nil {
		t.Fatalf("retried DeleteKey failed: %v", err)
	}
	if _, err := storage.GetKey(ctx, keyStorage, attrs.ID()); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("key blob after the retried delete: err = %v, want ErrNotFound", err)
	}
	if _, err := keyStorage.Get(ctx, metadataPath(attrs.ID())); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("metadata record after the retried delete: err = %v, want ErrNotFound", err)
	}
}

// afterFirstDeleteStorage runs hook once, right after its first Delete, and
// forwards guarded deletes to the store it wraps.
type afterFirstDeleteStorage struct {
	storage.Backend
	hook func()
	done bool
}

// Delete delegates, then runs the hook the first time.
func (s *afterFirstDeleteStorage) Delete(ctx context.Context, key string) error {
	err := s.Backend.Delete(ctx, key)
	if !s.done {
		s.done = true
		s.hook()
	}
	return err
}

// CompareAndDelete forwards to the wrapped store's guarded delete, then runs
// the hook the first time, so the hook follows the first removal whether
// the delete takes the guarded path or the plain one.
func (s *afterFirstDeleteStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	cad, ok := s.Backend.(storage.CompareAndDeleter)
	if !ok {
		return false, storage.ErrCompareAndDeleteUnsupported
	}
	deleted, err := cad.CompareAndDelete(ctx, key, expected)
	if !s.done {
		s.done = true
		s.hook()
	}
	return deleted, err
}

// blobDeleteFailStorage fails every delete except of a metadata record.
type blobDeleteFailStorage struct {
	storage.Backend
}

// Delete rejects key blob paths and delegates metadata paths.
func (s *blobDeleteFailStorage) Delete(ctx context.Context, key string) error {
	if !strings.HasPrefix(key, "meta/") {
		return errors.New("injected key blob delete failure")
	}
	return s.Backend.Delete(ctx, key)
}

// metaDeleteFailStorage fails deletes of metadata records only.
type metaDeleteFailStorage struct {
	storage.Backend
}

// Delete rejects metadata paths and delegates everything else.
func (s *metaDeleteFailStorage) Delete(ctx context.Context, key string) error {
	if strings.HasPrefix(key, "meta/") {
		return &errs.Message{Msg: "injected metadata delete failure"}
	}
	return s.Backend.Delete(ctx, key)
}

// TestParseStorageKeyID covers every segment count the stored identifier
// format produces, including the shapes that are not valid identifiers.
// requireKeyPurgeable checks what a tenant purge relies on. A key blob that
// is still there must be listed under its tenant, or the purge, which
// enumerates the listing, passes over it. A key blob that is gone must leave
// nothing under its identifier behind.
func requireKeyPurgeable(t *testing.T, keyStorage storage.Backend, attrs *types.KeyAttributes) {
	t.Helper()
	ctx := context.Background()
	if _, err := storage.GetKey(ctx, keyStorage, attrs.ID()); err == nil {
		listed, err := sharedBackends(t, keyStorage, 1)[0].ListKeys(ctx)
		if err != nil {
			t.Fatalf("ListKeys failed: %v", err)
		}
		if got := findByCN(t, listed, attrs.CN).TenantID; got != attrs.TenantID {
			t.Fatalf("the key blob is listed under tenant %q, want %q: a purge of the tenant passes over it", got, attrs.TenantID)
		}
		return
	}
	left, err := keyStorage.List(ctx, "")
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	for _, k := range left {
		if strings.Contains(k, attrs.ID()) {
			t.Fatalf("%q is left behind after its key blob is gone", k)
		}
	}
}

// purgeTenant deletes every key the listing attributes to tenantID, the way a
// tenant purge does.
func purgeTenant(t *testing.T, be *PKCS8Backend, tenantID string) {
	t.Helper()
	ctx := context.Background()
	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	// The listing itself finishes what a delete left of a key whose blob is
	// gone.
	for _, k := range listed {
		if k.TenantID != tenantID {
			continue
		}
		if err := be.DeleteKey(ctx, tenantRSAAttrs(k.TenantID, k.CN)); err != nil {
			t.Fatalf("purge DeleteKey(%s) failed: %v", k.CN, err)
		}
	}
}

// TestDeleteKey_InterruptedDeleteLeavesKeyPurgeable: a DeleteKey that stops
// for good right after it removes the metadata record -- the process dies, or
// the store becomes unreachable -- must leave the key blob where a purge of
// its tenant finds and removes it.
func TestDeleteKey_InterruptedDeleteLeavesKeyPurgeable(t *testing.T) {
	for _, guarded := range []bool{true, false} {
		name := "unguarded store"
		if guarded {
			name = "guarded store"
		}
		t.Run(name, func(t *testing.T) {
			keyStorage := storage.New()
			be := sharedBackends(t, keyStorage, 1)[0]
			ctx := context.Background()
			attrs := tenantRSAAttrs("tenant-a", "stops-after-record.com")
			if _, err := be.GenerateKey(ctx, attrs); err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}

			be.storage = &stopAfterRecordStorage{Backend: keyStorage, guarded: guarded}
			if err := be.DeleteKey(ctx, attrs); err == nil {
				t.Fatal("DeleteKey must report the store failure")
			}
			be.storage = keyStorage

			purgeTenant(t, be, "tenant-a")
			if _, err := storage.GetKey(ctx, keyStorage, attrs.ID()); !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("key blob after a purge of its tenant: err = %v, want ErrNotFound", err)
			}
			requireKeyPurgeable(t, keyStorage, attrs)
		})
	}
}

// TestGenerateKey_DeleteBetweenBlobAndRecordLeavesNoRecord: another instance
// that deletes the key after GenerateKey stored the key blob and before it
// stored the metadata record must not end up with a record and no key.
func TestGenerateKey_DeleteBetweenBlobAndRecordLeavesNoRecord(t *testing.T) {
	keyStorage := storage.New()
	bes := sharedBackends(t, keyStorage, 2)
	creator, deleter := bes[0], bes[1]
	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "deleted-mid-create.com")

	deleted := false
	creator.storage = &beforeRecordPutStorage{Backend: keyStorage, hook: func() {
		deleted = deleter.DeleteKey(ctx, attrs) == nil
	}}
	_, _ = creator.GenerateKey(ctx, attrs)
	if !deleted {
		t.Fatal("the other instance's DeleteKey must find and remove the key blob")
	}

	requireKeyPurgeable(t, keyStorage, attrs)
}

// TestDeleteKey_FailedBlobRemovalKeepsReplacementsRecord: when the deleter's
// key blob removal fails while another instance removes the key and a third
// creates a replacement under the same identifier, nothing the deleter does
// may remove the replacement's blob or record.
func TestDeleteKey_FailedBlobRemovalKeepsReplacementsRecord(t *testing.T) {
	keyStorage := storage.New()
	bes := sharedBackends(t, keyStorage, 2)
	deleter, creator := bes[0], bes[1]
	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "replaced-after-failure.com")
	if _, err := deleter.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	created := false
	deleter.storage = &replaceOnBlobRemovalStorage{
		Backend: keyStorage,
		// While the deleter removes the key blob, another instance removes
		// the key and a third creates a replacement under the same
		// identifier; then the deleter's own removal fails.
		hook: func() {
			if err := storage.DeleteKey(ctx, keyStorage, attrs.ID()); err != nil {
				t.Errorf("removing the key blob: %v", err)
			}
			_, err := creator.GenerateKey(ctx, attrs)
			created = err == nil
		},
	}
	if err := deleter.DeleteKey(ctx, attrs); err == nil {
		t.Fatal("DeleteKey must report a failure to remove the key blob")
	}
	if !created {
		t.Fatal("the replacement key was not created")
	}

	if _, err := storage.GetKey(ctx, keyStorage, attrs.ID()); err != nil {
		t.Fatalf("the replacement's key blob was removed: %v", err)
	}
	if _, err := keyStorage.Get(ctx, metadataPath(attrs.ID())); err != nil {
		t.Fatalf("the replacement's metadata record was removed: %v", err)
	}
	requireKeyPurgeable(t, keyStorage, attrs)
}

// markerDeleteFailStorage fails every removal of a delete-intent marker, as a
// store does when the process removing a key dies after its key blob went.
type markerDeleteFailStorage struct {
	storage.Backend
	guarded bool
}

// Delete rejects marker paths and delegates everything else.
func (s *markerDeleteFailStorage) Delete(ctx context.Context, key string) error {
	if strings.HasPrefix(key, "deleting/") {
		return &errs.Message{Msg: "injected marker delete failure"}
	}
	return s.Backend.Delete(ctx, key)
}

// CompareAndDelete rejects marker paths and delegates the rest when guarded.
func (s *markerDeleteFailStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if !s.guarded {
		return false, storage.ErrCompareAndDeleteUnsupported
	}
	if strings.HasPrefix(key, "deleting/") {
		return false, &errs.Message{Msg: "injected marker delete failure"}
	}
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// TestDeleteKey_MarkerLeftAfterBlobRemovalStaysReachable: a DeleteKey that
// removes the key blob and then fails to remove its delete-intent marker must
// leave the marker where a purge of the key's tenant -- which lists the
// deletion remnants beside the keys -- finds and removes it.
func TestDeleteKey_MarkerLeftAfterBlobRemovalStaysReachable(t *testing.T) {
	for _, guarded := range []bool{true, false} {
		name := "unguarded store"
		if guarded {
			name = "guarded store"
		}
		t.Run(name, func(t *testing.T) {
			keyStorage := storage.New()
			be := sharedBackends(t, keyStorage, 1)[0]
			ctx := context.Background()
			attrs := tenantRSAAttrs("tenant-a", "marker-left.com")
			if _, err := be.GenerateKey(ctx, attrs); err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}

			be.storage = &markerDeleteFailStorage{Backend: keyStorage, guarded: guarded}
			if err := be.DeleteKey(ctx, attrs); err == nil {
				t.Fatal("DeleteKey must report the failure to remove its marker")
			}
			be.storage = keyStorage
			if _, err := keyStorage.Get(ctx, deleteIntentPath(attrs.ID())); err != nil {
				t.Fatalf("the failed delete must leave its marker: %v", err)
			}

			purgeTenant(t, be, "tenant-a")
			requireKeyPurgeable(t, keyStorage, attrs)
		})
	}
}

// beforeBlobRemovalStorage runs hook once, just before the first removal of a
// key blob, and forwards guarded deletes to the store it wraps.
type beforeBlobRemovalStorage struct {
	storage.Backend
	hook func()
}

// runHook runs the hook the first time a key blob is removed.
func (s *beforeBlobRemovalStorage) runHook(key string) {
	if strings.HasPrefix(key, "keys/") && s.hook != nil {
		hook := s.hook
		s.hook = nil
		hook()
	}
}

// Delete runs the hook before the first key blob removal, then delegates.
func (s *beforeBlobRemovalStorage) Delete(ctx context.Context, key string) error {
	s.runHook(key)
	return s.Backend.Delete(ctx, key)
}

// CompareAndDelete runs the hook before the first key blob removal, then
// delegates.
func (s *beforeBlobRemovalStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	s.runHook(key)
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// TestDeleteKey_BlobRemovalKeepsReplacementKey: when, after DeleteKey has
// removed the metadata record (or found only a marker), another instance
// finishes the delete and a third creates a key under the same identifier,
// the first DeleteKey must leave that new key whole.
func TestDeleteKey_BlobRemovalKeepsReplacementKey(t *testing.T) {
	for _, tc := range []struct {
		name       string
		markerOnly bool
	}{
		{name: "existing key", markerOnly: false},
		{name: "marker left by an interrupted delete", markerOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyStorage := storage.New()
			bes := sharedBackends(t, keyStorage, 3)
			deleter, other, creator := bes[0], bes[1], bes[2]
			ctx := context.Background()
			attrs := tenantRSAAttrs("tenant-a", "replaced-mid-delete.com")
			if _, err := deleter.GenerateKey(ctx, attrs); err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			if tc.markerOnly {
				record, err := keyStorage.Get(ctx, metadataPath(attrs.ID()))
				if err != nil {
					t.Fatalf("reading the record: %v", err)
				}
				if err := keyStorage.Put(ctx, deleteIntentPath(attrs.ID()), record); err != nil {
					t.Fatalf("writing the marker: %v", err)
				}
				if err := keyStorage.Delete(ctx, metadataPath(attrs.ID())); err != nil {
					t.Fatalf("removing the record: %v", err)
				}
			}

			created := false
			deleter.storage = &beforeBlobRemovalStorage{Backend: keyStorage, hook: func() {
				if err := other.DeleteKey(ctx, attrs); err != nil {
					t.Errorf("DeleteKey on the other instance failed: %v", err)
				}
				_, err := creator.GenerateKey(ctx, attrs)
				created = err == nil
			}}
			_ = deleter.DeleteKey(ctx, attrs)
			if !created {
				t.Fatal("the replacement key was not created")
			}

			if _, err := storage.GetKey(ctx, keyStorage, attrs.ID()); err != nil {
				t.Fatalf("the replacement's key blob was removed: %v", err)
			}
			if _, err := keyStorage.Get(ctx, metadataPath(attrs.ID())); err != nil {
				t.Fatalf("the replacement's metadata record was removed: %v", err)
			}
			requireKeyPurgeable(t, keyStorage, attrs)
		})
	}
}

// stopAfterRecordStorage fails every operation once a metadata record has been
// removed, as a store does when the process removing it dies right after.
type stopAfterRecordStorage struct {
	storage.Backend
	guarded bool
	stopped bool
}

var errStoreStopped = errors.New("injected: store unreachable")

// Get fails once stopped.
func (s *stopAfterRecordStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if s.stopped {
		return nil, errStoreStopped
	}
	return s.Backend.Get(ctx, key)
}

// Put fails once stopped.
func (s *stopAfterRecordStorage) Put(ctx context.Context, key string, value []byte) error {
	if s.stopped {
		return errStoreStopped
	}
	return s.Backend.Put(ctx, key, value)
}

// PutIfAbsent fails once stopped.
func (s *stopAfterRecordStorage) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if s.stopped {
		return false, errStoreStopped
	}
	return s.Backend.PutIfAbsent(ctx, key, value)
}

// Delete fails once stopped, and stops after removing a record.
func (s *stopAfterRecordStorage) Delete(ctx context.Context, key string) error {
	if s.stopped {
		return errStoreStopped
	}
	err := s.Backend.Delete(ctx, key)
	s.stopped = err == nil && strings.HasPrefix(key, "meta/")
	return err
}

// CompareAndDelete fails once stopped, and stops after removing a record.
func (s *stopAfterRecordStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if !s.guarded {
		return false, storage.ErrCompareAndDeleteUnsupported
	}
	if s.stopped {
		return false, errStoreStopped
	}
	deleted, err := s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
	s.stopped = deleted && strings.HasPrefix(key, "meta/")
	return deleted, err
}

// beforeRecordPutStorage runs hook once, just before the first metadata record
// is written, and forwards guarded deletes.
type beforeRecordPutStorage struct {
	storage.Backend
	hook func()
}

// Put runs the hook before the first record write, then delegates.
func (s *beforeRecordPutStorage) Put(ctx context.Context, key string, value []byte) error {
	if strings.HasPrefix(key, "meta/") && s.hook != nil {
		hook := s.hook
		s.hook = nil
		hook()
	}
	return s.Backend.Put(ctx, key, value)
}

// CompareAndDelete forwards to the wrapped store's guarded delete.
// PutIfAbsent runs the hook as Put does: a record is created with it.
func (s *beforeRecordPutStorage) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if strings.HasPrefix(key, "meta/") && s.hook != nil {
		hook := s.hook
		s.hook = nil
		hook()
	}
	return s.Backend.PutIfAbsent(ctx, key, value)
}

func (s *beforeRecordPutStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// replaceOnBlobRemovalStorage fails every removal of a key blob, guarded or
// not, and runs hook once, just before the first of them fails.
type replaceOnBlobRemovalStorage struct {
	storage.Backend
	hook func()
}

// failBlobRemoval runs the hook the first time and reports whether key is a
// key blob, whose removal fails.
func (s *replaceOnBlobRemovalStorage) failBlobRemoval(key string) bool {
	if !strings.HasPrefix(key, "keys/") {
		return false
	}
	if s.hook != nil {
		hook := s.hook
		s.hook = nil
		hook()
	}
	return true
}

// Delete fails key blob removals and delegates the rest.
func (s *replaceOnBlobRemovalStorage) Delete(ctx context.Context, key string) error {
	if s.failBlobRemoval(key) {
		return errors.New("injected key blob delete failure")
	}
	return s.Backend.Delete(ctx, key)
}

// CompareAndDelete fails key blob removals and delegates the rest.
func (s *replaceOnBlobRemovalStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if s.failBlobRemoval(key) {
		return false, errors.New("injected key blob delete failure")
	}
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func TestParseStorageKeyID(t *testing.T) {
	tests := []struct {
		name string
		id   string
		want storageKeyID
	}{
		{
			name: "four segments carry neither tenant nor partition",
			id:   "sw:tls:example.com:rsa",
			want: storageKeyID{StoreType: "sw", KeyType: "tls", CN: "example.com", Algorithm: "rsa"},
		},
		{
			name: "five segments read the leading segment as a partition",
			id:   "slot-1:sw:tls:example.com:rsa",
			want: storageKeyID{Partition: "slot-1", StoreType: "sw", KeyType: "tls", CN: "example.com", Algorithm: "rsa"},
		},
		{
			name: "six segments carry tenant then partition",
			id:   "tenant-a:slot-1:sw:tls:example.com:rsa",
			want: storageKeyID{TenantID: "tenant-a", Partition: "slot-1", StoreType: "sw", KeyType: "tls", CN: "example.com", Algorithm: "rsa"},
		},
		{
			name: "extra segments belong to the common name",
			id:   "tenant-a:slot-1:sw:tls:host:8443:rsa",
			want: storageKeyID{TenantID: "tenant-a", Partition: "slot-1", StoreType: "sw", KeyType: "tls", CN: "host:8443", Algorithm: "rsa"},
		},
		{
			name: "a bare name is a common name with defaults",
			id:   "just-a-name",
			want: storageKeyID{StoreType: "pkcs8", KeyType: "tls", CN: "just-a-name", Algorithm: "rsa"},
		},
		{
			name: "too few segments are not an identifier",
			id:   "sw:tls:example.com",
			want: storageKeyID{StoreType: "pkcs8", KeyType: "tls", CN: "sw:tls:example.com", Algorithm: "rsa"},
		},
		{
			name: "the empty string is a common name with defaults",
			id:   "",
			want: storageKeyID{StoreType: "pkcs8", KeyType: "tls", CN: "", Algorithm: "rsa"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseStorageKeyID(tt.id); got != tt.want {
				t.Errorf("parseStorageKeyID(%q) = %+v, want %+v", tt.id, got, tt.want)
			}
		})
	}
}

// TestParseStorageKeyID_RoundTripsGeneratedIdentifiers proves the parser and
// types.KeyAttributes.ID() agree on the six-segment form, so a reconstructed
// attribute set addresses the key it came from.
func TestParseStorageKeyID_RoundTripsGeneratedIdentifiers(t *testing.T) {
	attrs := createRSAAttrs("round-trip.com", 2048)
	attrs.TenantID = "tenant-a"
	attrs.Partition = types.Partition("slot-1")

	parsed := parseStorageKeyID(attrs.ID())
	if parsed.TenantID != "tenant-a" {
		t.Errorf("expected tenant-a, got %q", parsed.TenantID)
	}
	if parsed.Partition != "slot-1" {
		t.Errorf("expected slot-1, got %q", parsed.Partition)
	}
	if parsed.CN != "round-trip.com" {
		t.Errorf("expected round-trip.com, got %q", parsed.CN)
	}
}
