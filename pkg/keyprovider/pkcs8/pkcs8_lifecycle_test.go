package pkcs8

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// CompareAndDelete applies the one-shot metadata delete fault to the guarded delete too.
func (s *interruptingStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if s.failMetaDelete && strings.HasPrefix(key, "meta/") {
		s.failMetaDelete = false
		return false, errors.New("injected interruption on metadata delete")
	}
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// hookedStorage runs beforeMetaDelete once, just before the first metadata delete reaches storage.
type hookedStorage struct {
	storage.Backend
	beforeMetaDelete func()
}

func (s *hookedStorage) fire(key string) {
	if s.beforeMetaDelete != nil && strings.HasPrefix(key, "meta/") {
		hook := s.beforeMetaDelete
		s.beforeMetaDelete = nil
		hook()
	}
}

func (s *hookedStorage) Delete(ctx context.Context, key string) error {
	s.fire(key)
	return s.Backend.Delete(ctx, key)
}

func (s *hookedStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	s.fire(key)
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func TestGenerateKey_FailedRollbackDoesNotInheritStaleExportable(t *testing.T) {
	be, keyStorage := newOrphanTestBackend(t)
	ctx := context.Background()

	old := tenantRSAAttrs("tenant-a", "inherit.com")
	old.Exportable = true
	if _, err := be.GenerateKey(ctx, old); err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	be.storage = &interruptingStorage{Backend: keyStorage, failMetaDelete: true}
	if err := be.DeleteKey(ctx, old); err == nil {
		t.Fatal("the interrupted DeleteKey must report its failure")
	}

	fresh := tenantRSAAttrs("tenant-a", "inherit.com")
	fresh.Exportable = false
	be.storage = &interruptingStorage{Backend: keyStorage, failMetaPut: true, failMetaDelete: true}
	if _, err := be.GenerateKey(ctx, fresh); err == nil {
		t.Fatal("GenerateKey must report the failed metadata write")
	}

	be.storage = keyStorage
	listed, err := be.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if findByCN(t, listed, "inherit.com").Exportable {
		t.Error("a key generated non-exportable is listed exportable under the stale metadata record")
	}
}
