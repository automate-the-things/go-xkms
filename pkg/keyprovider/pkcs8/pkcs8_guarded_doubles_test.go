package pkcs8

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// The storage doubles below pass the guarded delete through to the wrapped storage.

func (w *wrappedNotFoundStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return w.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func (m *mockStorageError) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return m.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func (m *mockStorageErrorOnExists) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return m.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func (m *mockStorageGetError) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return m.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}
