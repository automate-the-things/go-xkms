package pkcs8

import (
	"bytes"
	"context"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// noGuardedDeleteStorage hides the wrapped backend's CompareAndDelete.
type noGuardedDeleteStorage struct {
	storage.Backend
}

// guardedUnavailableStorage offers CompareAndDelete but reports guarded writes unavailable.
type guardedUnavailableStorage struct {
	storage.Backend
}

func (s *guardedUnavailableStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return false, storage.ErrCompareAndDeleteUnsupported
}

func (s *guardedUnavailableStorage) GuardedWritesAvailable() bool { return false }

// TestNewBackend_RefusesStorageWithoutGuardedDelete proves a storage backend
// that cannot compare-and-delete is refused when the backend is built, and
// that a destructive call on such storage removes no key blob.
func TestNewBackend_RefusesStorageWithoutGuardedDelete(t *testing.T) {
	wrappers := map[string]func(storage.Backend) storage.Backend{
		"no CompareAndDeleter": func(b storage.Backend) storage.Backend {
			return &noGuardedDeleteStorage{Backend: b}
		},
		"guarded writes unavailable": func(b storage.Backend) storage.Backend {
			return &guardedUnavailableStorage{Backend: b}
		},
	}
	for name, wrap := range wrappers {
		t.Run(name, func(t *testing.T) {
			if _, err := NewBackend(&Config{KeyStorage: wrap(storage.New()), AllowPlaintextKeys: true}); err == nil {
				t.Fatal("NewBackend accepted storage without a usable compare-and-delete")
			}

			be, keyStorage := newOrphanTestBackend(t)
			ctx := context.Background()
			attrs := tenantRSAAttrs("tenant-a", "guarded-delete.com")
			if _, err := be.GenerateKey(ctx, attrs); err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			keyID := attrs.ID()
			before, err := storage.GetKey(ctx, keyStorage, keyID)
			if err != nil {
				t.Fatalf("GetKey failed: %v", err)
			}

			be.storage = wrap(keyStorage)
			if err := be.DeleteKey(ctx, attrs); err == nil {
				t.Error("DeleteKey succeeded on storage without a usable compare-and-delete")
			}
			if err := be.RotateKey(ctx, attrs); err == nil {
				t.Error("RotateKey succeeded on storage without a usable compare-and-delete")
			}

			after, err := storage.GetKey(ctx, keyStorage, keyID)
			if err != nil {
				t.Fatalf("the key blob was removed: %v", err)
			}
			if !bytes.Equal(before, after) {
				t.Error("the key blob was replaced")
			}
			if _, err := keyStorage.Get(ctx, metadataPath(keyID)); err != nil {
				t.Errorf("the metadata record was removed: %v", err)
			}
		})
	}
}
