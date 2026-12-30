package pkcs8

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var (
	errInjectedRecordWrite = &errs.Message{Msg: "injected metadata put failure"}
	errInjectedBlobRemoval = &errs.Message{Msg: "injected key blob removal failure"}
)

// recordWriteRaceStorage runs a hook before the first metadata record write,
// then fails that write. guarded says whether it offers the guarded removal.
type recordWriteRaceStorage struct {
	storage.Backend
	guarded           bool
	failRemoval       bool
	beforeRecordWrite func()
}

// failRecordWrite reports whether the write of key is the one to fail, after
// running the hook.
func (s *recordWriteRaceStorage) failRecordWrite(key string) bool {
	if s.beforeRecordWrite == nil || !strings.HasPrefix(key, "meta/") {
		return false
	}
	hook := s.beforeRecordWrite
	s.beforeRecordWrite = nil
	hook()
	return true
}

func (s *recordWriteRaceStorage) Put(ctx context.Context, key string, value []byte) error {
	if s.failRecordWrite(key) {
		return errInjectedRecordWrite
	}
	return s.Backend.Put(ctx, key, value)
}

func (s *recordWriteRaceStorage) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if s.failRecordWrite(key) {
		return false, errInjectedRecordWrite
	}
	return s.Backend.PutIfAbsent(ctx, key, value)
}

func (s *recordWriteRaceStorage) Delete(ctx context.Context, key string) error {
	if s.failRemoval {
		return errInjectedBlobRemoval
	}
	return s.Backend.Delete(ctx, key)
}

func (s *recordWriteRaceStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if !s.guarded {
		return false, storage.ErrCompareAndDeleteUnsupported
	}
	if s.failRemoval {
		return false, errInjectedBlobRemoval
	}
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// forEachRemovalKind runs test over a store with the guarded removal and over
// one without it.
func forEachRemovalKind(t *testing.T, test func(t *testing.T, guarded bool)) {
	t.Helper()
	t.Run("guarded removal", func(t *testing.T) { test(t, true) })
	t.Run("plain removal", func(t *testing.T) { test(t, false) })
}

// generateWithFailedRecordWrite runs GenerateKey over race and returns its
// error, which must wrap the record write's.
func generateWithFailedRecordWrite(t *testing.T, race *recordWriteRaceStorage, attrs *types.KeyAttributes) error {
	t.Helper()
	be, err := NewBackend(&Config{KeyStorage: race, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend failed: %v", err)
	}
	// Closing the backend closes the store the test still reads.
	t.Cleanup(func() { _ = be.Close() })

	_, err = be.(*PKCS8Backend).GenerateKey(context.Background(), attrs)
	if !errors.Is(err, errInjectedRecordWrite) {
		t.Fatalf("GenerateKey must wrap the metadata write failure, got: %v", err)
	}
	return err
}

// TestGenerateKey_RollbackSparesReplacementFromAnotherInstance proves a failed
// generation's rollback never removes the blob or metadata of a replacement key
// another instance sharing the storage generated under the same ID meanwhile.
func TestGenerateKey_RollbackSparesReplacementFromAnotherInstance(t *testing.T) {
	forEachRemovalKind(t, func(t *testing.T, guarded bool) {
		shared := storage.New()
		realB, err := NewBackend(&Config{KeyStorage: shared, AllowPlaintextKeys: true})
		if err != nil {
			t.Fatalf("NewBackend (B) failed: %v", err)
		}
		beB := realB.(*PKCS8Backend)
		defer func() { _ = beB.Close() }()

		ctx := context.Background()
		attrs := tenantRSAAttrs("tenant-a", "rollback-race.com")
		keyID := attrs.ID()

		var hookErr error
		race := &recordWriteRaceStorage{Backend: shared, guarded: guarded}
		race.beforeRecordWrite = func() {
			if hookErr = storage.DeleteKey(ctx, shared, keyID); hookErr != nil {
				return
			}
			_, hookErr = beB.GenerateKey(ctx, attrs)
		}
		err = generateWithFailedRecordWrite(t, race, attrs)
		if hookErr != nil {
			t.Fatalf("instance B could not replace the key: %v", hookErr)
		}
		if strings.Contains(err.Error(), "rollback") {
			t.Errorf("another key's blob is no failed rollback, got: %v", err)
		}

		if _, err := shared.Get(ctx, metadataPath(keyID)); err != nil {
			t.Fatalf("A's rollback removed B's metadata record: %v", err)
		}
		if _, err := storage.GetKey(ctx, shared, keyID); err != nil {
			t.Fatalf("A's rollback removed B's key blob: %v", err)
		}
		if _, err := beB.GetKey(ctx, attrs); err != nil {
			t.Fatalf("B's replacement key is no longer usable: %v", err)
		}
	})
}

// TestGenerateKey_RollbackOfRemovedBlobIsNoFailure proves a blob another
// instance already removed is not reported as a failed rollback.
func TestGenerateKey_RollbackOfRemovedBlobIsNoFailure(t *testing.T) {
	forEachRemovalKind(t, func(t *testing.T, guarded bool) {
		shared := storage.New()
		attrs := tenantRSAAttrs("tenant-a", "rollback-gone.com")

		var hookErr error
		race := &recordWriteRaceStorage{Backend: shared, guarded: guarded}
		race.beforeRecordWrite = func() {
			hookErr = storage.DeleteKey(context.Background(), shared, attrs.ID())
		}
		err := generateWithFailedRecordWrite(t, race, attrs)
		if hookErr != nil {
			t.Fatalf("could not remove the key blob: %v", hookErr)
		}
		if strings.Contains(err.Error(), "rollback") {
			t.Errorf("a blob already gone is no failed rollback, got: %v", err)
		}
	})
}

// TestGenerateKey_RollbackRemovesOwnBlob proves the rollback removes the blob
// the failed call stored.
func TestGenerateKey_RollbackRemovesOwnBlob(t *testing.T) {
	forEachRemovalKind(t, func(t *testing.T, guarded bool) {
		shared := storage.New()
		attrs := tenantRSAAttrs("tenant-a", "rollback-own.com")
		race := &recordWriteRaceStorage{Backend: shared, guarded: guarded, beforeRecordWrite: func() {}}
		_ = generateWithFailedRecordWrite(t, race, attrs)

		if _, err := storage.GetKey(context.Background(), shared, attrs.ID()); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("the failed generation's key blob must be gone, got: %v", err)
		}
	})
}

// TestGenerateKey_RollbackFailureIsNamed proves a removal that fails is named
// next to the record write's error.
func TestGenerateKey_RollbackFailureIsNamed(t *testing.T) {
	forEachRemovalKind(t, func(t *testing.T, guarded bool) {
		attrs := tenantRSAAttrs("tenant-a", "rollback-fails.com")
		race := &recordWriteRaceStorage{Backend: storage.New(), guarded: guarded, failRemoval: true, beforeRecordWrite: func() {}}
		err := generateWithFailedRecordWrite(t, race, attrs)
		if !strings.Contains(err.Error(), "rollback of key") || !strings.Contains(err.Error(), errInjectedBlobRemoval.Error()) {
			t.Errorf("the failed rollback must be named, got: %v", err)
		}
	})
}
