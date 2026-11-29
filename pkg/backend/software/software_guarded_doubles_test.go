package software

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// The storage doubles below pass the guarded delete through to the wrapped storage.

func (s *countingListFailStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func (s *closeFailStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func (s *putFailStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func (s *metadataFailStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

func (s *capturingStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}
