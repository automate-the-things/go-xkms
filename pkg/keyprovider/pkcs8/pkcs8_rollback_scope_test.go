package pkcs8

import (
	"context"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// metaPutRaceStorage runs a hook before the first metadata Put, then fails that Put.
type metaPutRaceStorage struct {
	storage.Backend
	beforeMetaPut func()
}

func (s *metaPutRaceStorage) Put(ctx context.Context, key string, value []byte) error {
	if s.beforeMetaPut != nil && strings.HasPrefix(key, "meta/") {
		hook := s.beforeMetaPut
		s.beforeMetaPut = nil
		hook()
		return &errs.Message{Msg: "injected metadata put failure"}
	}
	return s.Backend.Put(ctx, key, value)
}

func (s *metaPutRaceStorage) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	return s.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, key, expected)
}

// TestGenerateKey_RollbackSparesReplacementFromAnotherInstance proves a failed
// generation's rollback never removes the blob or metadata of a replacement key
// another instance sharing the storage generated under the same ID meanwhile.
func TestGenerateKey_RollbackSparesReplacementFromAnotherInstance(t *testing.T) {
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
	race := &metaPutRaceStorage{Backend: shared}
	race.beforeMetaPut = func() {
		if hookErr = storage.DeleteKey(ctx, shared, keyID); hookErr != nil {
			return
		}
		_, hookErr = beB.GenerateKey(ctx, attrs)
	}
	realA, err := NewBackend(&Config{KeyStorage: race, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend (A) failed: %v", err)
	}
	beA := realA.(*PKCS8Backend)
	defer func() { _ = beA.Close() }()

	if _, err := beA.GenerateKey(ctx, attrs); err == nil {
		t.Fatal("GenerateKey (A) must report the metadata write failure")
	}
	if hookErr != nil {
		t.Fatalf("instance B could not replace the key: %v", hookErr)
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
}
