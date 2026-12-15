package pkcs8

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

var (
	errInjectedMetaPut   = &errs.Message{Msg: "injected metadata put acknowledgement loss"}
	errInjectedKeyDelete = &errs.Message{Msg: "injected key delete failure"}
	errInjectedKeyGet    = &errs.Message{Msg: "injected key read failure"}
)

// bindingFaultStorage injects faults on metadata writes and key-blob deletes.
type bindingFaultStorage struct {
	storage.Backend
	commitThenFailMetaPut bool
	failKeyDelete         bool
	failKeyGet            bool
}

func (s *bindingFaultStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if s.failKeyGet && strings.HasPrefix(key, "keys/") {
		return nil, errInjectedKeyGet
	}
	return s.Backend.Get(ctx, key)
}

func (s *bindingFaultStorage) Put(ctx context.Context, key string, value []byte) error {
	if s.commitThenFailMetaPut && strings.HasPrefix(key, "meta/") {
		s.commitThenFailMetaPut = false
		if err := s.Backend.Put(ctx, key, value); err != nil {
			return err
		}
		return errInjectedMetaPut
	}
	return s.Backend.Put(ctx, key, value)
}

func (s *bindingFaultStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if s.failKeyDelete && strings.HasPrefix(key, "keys/") {
		return false, errInjectedKeyDelete
	}
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// TestGenerateKey_RollbackKeepsMetadataWhileBlobRemains proves a rollback whose
// blob delete fails leaves the committed metadata record bound to that blob.
func TestGenerateKey_RollbackKeepsMetadataWhileBlobRemains(t *testing.T) {
	shared := storage.New()
	faulty := &bindingFaultStorage{Backend: shared, commitThenFailMetaPut: true, failKeyDelete: true}
	be, err := NewBackend(&Config{KeyStorage: faulty, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend failed: %v", err)
	}
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	attrs := tenantRSAAttrs("tenant-a", "rollback-keep-meta.com")
	keyID := attrs.ID()

	_, err = be.GenerateKey(ctx, attrs)
	if !errors.Is(err, errInjectedMetaPut) || !errors.Is(err, errInjectedKeyDelete) {
		t.Fatalf("GenerateKey must report the metadata and rollback failures, got %v", err)
	}
	blob, err := storage.GetKey(ctx, shared, keyID)
	if err != nil {
		t.Fatalf("the failed blob delete must leave the key blob: %v", err)
	}
	data, err := shared.Get(ctx, metadataPath(keyID))
	if err != nil {
		t.Fatalf("rollback removed the metadata record while the key blob remains: %v", err)
	}
	metadata, err := decodeKeyMetadata(data)
	if err != nil || !metadata.boundTo(blob) || metadata.TenantID != "tenant-a" {
		t.Fatalf("kept metadata record is not the bound tenant record: %+v, %v", metadata, err)
	}

	plain, err := NewBackend(&Config{KeyStorage: shared, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend (plain) failed: %v", err)
	}
	defer func() { _ = plain.Close() }()
	listed, err := plain.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if len(listed) != 1 || listed[0].TenantID != "tenant-a" {
		t.Fatalf("the remaining key must list under its tenant, got %+v", listed)
	}
}

// TestListKeys_BlobReadFailurePropagates proves an unreadable key blob fails
// ListKeys instead of listing the key without its metadata record.
func TestListKeys_BlobReadFailurePropagates(t *testing.T) {
	faulty := &bindingFaultStorage{Backend: storage.New()}
	be, err := NewBackend(&Config{KeyStorage: faulty, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend failed: %v", err)
	}
	defer func() { _ = be.Close() }()

	ctx := context.Background()
	if _, err := be.GenerateKey(ctx, tenantRSAAttrs("tenant-a", "unreadable-blob.com")); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	faulty.failKeyGet = true
	listed, err := be.ListKeys(ctx)
	if !errors.Is(err, errInjectedKeyGet) {
		t.Fatalf("ListKeys must return the blob read failure, got %+v, %v", listed, err)
	}
}
