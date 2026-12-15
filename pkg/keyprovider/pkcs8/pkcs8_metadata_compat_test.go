package pkcs8

import (
	"context"
	"crypto"
	"encoding/json"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestListKeys_DigestlessSchema2RecordStillLoads proves a schema-version-2
// record written before records carried a blob digest keeps its fields, and
// that the next metadata write binds it to the stored blob.
func TestListKeys_DigestlessSchema2RecordStillLoads(t *testing.T) {
	be, keyStorage := newOrphanTestBackend(t)
	ctx := context.Background()

	attrs := tenantRSAAttrs("tenant-a", "digestless.com")
	attrs.Exportable = true
	attrs.Hash = crypto.SHA384
	if _, err := be.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	keyID := attrs.ID()

	previous, err := json.Marshal(map[string]interface{}{
		"schema_version": 2,
		"cn":             attrs.CN,
		"key_type":       attrs.KeyType.String(),
		"store_type":     string(attrs.StoreType),
		"key_algorithm":  attrs.KeyAlgorithm.String(),
		"tenant_id":      "tenant-a",
		"exportable":     true,
		"hash":           uint(crypto.SHA384),
		"key_origin":     string(types.KeyOriginGenerated),
	})
	if err != nil {
		t.Fatalf("marshal previous-format metadata: %v", err)
	}
	if err := keyStorage.Put(ctx, metadataPath(keyID), previous); err != nil {
		t.Fatalf("Put previous-format metadata failed: %v", err)
	}

	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	got := findByCN(t, listed, "digestless.com")
	if got.TenantID != "tenant-a" {
		t.Errorf("TenantID = %q, want tenant-a", got.TenantID)
	}
	if !got.Exportable {
		t.Error("Exportable was lost from the previous-format record")
	}
	if got.Hash != crypto.SHA384 {
		t.Errorf("Hash = %v, want %v", got.Hash, crypto.SHA384)
	}
	if got.KeyOrigin != types.KeyOriginGenerated {
		t.Errorf("KeyOrigin = %q, want %q", got.KeyOrigin, types.KeyOriginGenerated)
	}

	// The next write binds the record to the stored blob.
	if err := WriteKeyMetadata(ctx, keyStorage, keyID, attrs); err != nil {
		t.Fatalf("WriteKeyMetadata failed: %v", err)
	}
	data, err := keyStorage.Get(ctx, metadataPath(keyID))
	if err != nil {
		t.Fatalf("Get metadata failed: %v", err)
	}
	record, err := decodeKeyMetadata(data)
	if err != nil {
		t.Fatalf("decode rewritten metadata: %v", err)
	}
	blob, err := storage.GetKey(ctx, keyStorage, keyID)
	if err != nil {
		t.Fatalf("GetKey failed: %v", err)
	}
	if record.BlobDigest != blobDigest(blob) {
		t.Error("the rewritten record is not bound to the stored blob")
	}

	// A delete still releases the previous-format record with its key.
	if err := be.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey failed: %v", err)
	}
	if _, err := keyStorage.Get(ctx, metadataPath(keyID)); err == nil {
		t.Error("DeleteKey left the metadata record behind")
	}
}

func TestGenerateKey_FailedRollbackDoesNotInheritDigestlessSchema2Record(t *testing.T) {
	be, keyStorage := newOrphanTestBackend(t)
	ctx := context.Background()

	fresh := tenantRSAAttrs("tenant-a", "schema2-inherit.com")
	fresh.Exportable = false
	keyID := fresh.ID()

	previous, err := json.Marshal(map[string]interface{}{
		"schema_version": 2,
		"cn":             fresh.CN,
		"key_type":       fresh.KeyType.String(),
		"store_type":     string(fresh.StoreType),
		"key_algorithm":  fresh.KeyAlgorithm.String(),
		"tenant_id":      "tenant-a",
		"exportable":     true,
		"key_origin":     string(types.KeyOriginImported),
	})
	if err != nil {
		t.Fatalf("marshal previous-format metadata: %v", err)
	}
	if err := keyStorage.Put(ctx, metadataPath(keyID), previous); err != nil {
		t.Fatalf("Put previous-format metadata failed: %v", err)
	}

	be.storage = &interruptingStorage{Backend: keyStorage, failMetaPut: true, failMetaDelete: true}
	if _, err := be.GenerateKey(ctx, fresh); err == nil {
		t.Fatal("GenerateKey must report the failed metadata write")
	}

	be.storage = keyStorage
	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	for _, attrs := range listed {
		if attrs.CN != fresh.CN {
			continue
		}
		if attrs.Exportable {
			t.Error("a key generated non-exportable is listed exportable under a digestless schema-2 record")
		}
		if attrs.KeyOrigin == types.KeyOriginImported {
			t.Error("a generated key carries the provenance of a digestless schema-2 record")
		}
	}
}
