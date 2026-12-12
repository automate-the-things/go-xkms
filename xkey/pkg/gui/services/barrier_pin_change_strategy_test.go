package services

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// strategyFailBackend serves the sealed root key without its ciphertext
// while armed: the record still parses and names its strategy, so the
// failure happens inside the strategy's unseal, where go-qrdb reports it as
// a credential mismatch.
type strategyFailBackend struct {
	xkms.StorageBackend
	armed atomic.Bool
}

func (b *strategyFailBackend) Get(ctx context.Context, key string) ([]byte, error) {
	value, err := b.StorageBackend.Get(ctx, key)
	if err != nil || !b.armed.Load() {
		return value, err
	}
	var record map[string]json.RawMessage
	if json.Unmarshal(value, &record) != nil {
		return value, nil
	}
	if _, sealedRootKey := record["strategy"]; !sealedRootKey {
		return value, nil
	}
	delete(record, "ciphertext")
	return json.Marshal(record)
}

// newStrategyFailBarrier returns an unsealed passphrase barrier on password
// whose store can be armed to fail inside the strategy.
func newStrategyFailBarrier(t *testing.T, password string) (*BarrierService, *strategyFailBackend) {
	t.Helper()
	barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
	var store *strategyFailBackend
	barrierSvc.SetBaseBackendFactory(func(dir string) (xkms.StorageBackend, error) {
		base, err := xkms.StorageOpenEngine(xkms.StorageEngineConfig{Kind: xkms.StorageEngineFile, Path: dir})
		if err != nil {
			return nil, err
		}
		store = &strategyFailBackend{StorageBackend: base}
		return store, nil
	})
	require.NoError(t, barrierSvc.Initialize(password, "passphrase"))
	require.NotNil(t, store)
	return barrierSvc, store
}

// writeBindingRecord overwrites the barrier's PIN-binding record with content.
func writeBindingRecord(b *BarrierService, content string) error {
	return os.WriteFile(filepath.Join(b.storageDir(), barrierPINBindingFile), []byte(content), 0o600)
}

func newOldPINBackend() *trackingPINBackend {
	return &trackingPINBackend{
		mockPINBackend: mockPINBackend{strategy: qrdbsdk.PINStrategySoftware, userPINSet: true},
		pin:            "old-pin",
	}
}

// A failure inside the barrier strategy is not proof that a PIN-bound
// barrier has a password of its own: the PIN change stops, the PIN stays
// and the barrier still opens with it.
func TestPINService_ChangeUserPIN_StrategyFailureAbortsPINChange(t *testing.T) {
	pins := newOldPINBackend()
	svc := newTestPINService(pins)

	barrierSvc, store := newStrategyFailBarrier(t, "old-pin")
	require.NoError(t, barrierSvc.recordPINBinding(true))
	svc.SetBarrierService(barrierSvc)

	store.armed.Store(true)
	err := svc.ChangeUserPIN("old-pin", "new-pin")
	store.armed.Store(false)
	require.ErrorIs(t, err, ErrBarrierCredentialUnverified)
	assert.Equal(t, "old-pin", pins.currentPIN(), "no PIN may be committed when the barrier check failed")
	assert.True(t, barrierAcceptsPIN(t, barrierSvc, "old-pin"), "the barrier must still open with the unchanged PIN")
}

// A PIN-bound barrier that does not open with the current PIN (it was
// resealed out of band, or the PIN backend drifted) stops the change.
func TestPINService_ChangeUserPIN_BoundBarrierMismatchFailsClosed(t *testing.T) {
	pins := newOldPINBackend()
	svc := newTestPINService(pins)

	barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
	require.NoError(t, barrierSvc.Initialize("other-secret", "passphrase"))
	require.NoError(t, barrierSvc.recordPINBinding(true))
	svc.SetBarrierService(barrierSvc)

	err := svc.ChangeUserPIN("old-pin", "new-pin")
	require.ErrorIs(t, err, ErrBarrierCredentialUnverified)
	assert.Equal(t, "old-pin", pins.currentPIN())
	assert.True(t, barrierAcceptsPIN(t, barrierSvc, "other-secret"), "the barrier seal must not change")
}

// With no binding record, main's "the barrier has its own password" path
// carries on: the PIN changes and the barrier keeps its password.
func TestPINService_ChangeUserPIN_NoBindingRecordKeepsOwnPassword(t *testing.T) {
	pins := newOldPINBackend()
	svc := newTestPINService(pins)

	barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
	require.NoError(t, barrierSvc.Initialize("barrier-password", "passphrase"))
	svc.SetBarrierService(barrierSvc)

	require.NoError(t, svc.ChangeUserPIN("old-pin", "new-pin"))
	assert.Equal(t, "new-pin", pins.currentPIN())
	assert.True(t, barrierAcceptsPIN(t, barrierSvc, "barrier-password"))
}

// A barrier recorded as independent of the PIN keeps its password too.
func TestPINService_ChangeUserPIN_IndependentRecordKeepsOwnPassword(t *testing.T) {
	pins := newOldPINBackend()
	svc := newTestPINService(pins)

	barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
	require.NoError(t, barrierSvc.Initialize("barrier-password", "passphrase"))
	require.NoError(t, barrierSvc.recordPINBinding(false))
	svc.SetBarrierService(barrierSvc)

	require.NoError(t, svc.ChangeUserPIN("old-pin", "new-pin"))
	assert.Equal(t, "new-pin", pins.currentPIN())
	assert.True(t, barrierAcceptsPIN(t, barrierSvc, "barrier-password"))
}

// A PIN-bound barrier that verifies is resealed, and main's rollback on a
// refused PIN change still puts it back on the old PIN.
func TestPINService_ChangeUserPIN_BoundBarrierRollbackUnchanged(t *testing.T) {
	t.Run("resealed", func(t *testing.T) {
		pins := newOldPINBackend()
		svc := newTestPINService(pins)
		barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
		require.NoError(t, barrierSvc.Initialize("old-pin", "passphrase"))
		require.NoError(t, barrierSvc.recordPINBinding(true))
		svc.SetBarrierService(barrierSvc)

		require.NoError(t, svc.ChangeUserPIN("old-pin", "new-pin"))
		assert.Equal(t, "new-pin", pins.currentPIN())
		assert.True(t, barrierAcceptsPIN(t, barrierSvc, "new-pin"))
	})
	t.Run("pin refused rolls back", func(t *testing.T) {
		pins := newOldPINBackend()
		pins.fail = errors.New("pin change refused")
		svc := newTestPINService(pins)
		barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
		require.NoError(t, barrierSvc.Initialize("old-pin", "passphrase"))
		require.NoError(t, barrierSvc.recordPINBinding(true))
		svc.SetBarrierService(barrierSvc)

		err := svc.ChangeUserPIN("old-pin", "new-pin")
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrBarrierCredentialUnverified)
		assert.Equal(t, "old-pin", pins.currentPIN())
		assert.True(t, barrierAcceptsPIN(t, barrierSvc, "old-pin"))
	})
}

// ChangePassword on a PIN-bound barrier reports a credential it cannot
// verify as ErrBarrierCredentialUnverified and leaves the seal as it was.
func TestBarrierService_ChangePassword_BoundUnverifiedFailsClosed(t *testing.T) {
	t.Run("strategy failure", func(t *testing.T) {
		barrierSvc, store := newStrategyFailBarrier(t, "old-pin")
		require.NoError(t, barrierSvc.recordPINBinding(true))

		store.armed.Store(true)
		err := barrierSvc.ChangePassword("old-pin", "new-pin")
		store.armed.Store(false)
		require.ErrorIs(t, err, ErrBarrierCredentialUnverified)
		assert.True(t, barrierAcceptsPIN(t, barrierSvc, "old-pin"))
	})
	t.Run("mismatch", func(t *testing.T) {
		barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
		require.NoError(t, barrierSvc.Initialize("old-pin", "passphrase"))
		require.NoError(t, barrierSvc.recordPINBinding(true))

		require.ErrorIs(t, barrierSvc.ChangePassword("wrong-pin", "new-pin"), ErrBarrierCredentialUnverified)
		assert.True(t, barrierAcceptsPIN(t, barrierSvc, "old-pin"))
	})
}

// An unreadable binding record stops a PIN change before anything changes.
func TestPINService_ChangeUserPIN_UnreadableBindingRecordStops(t *testing.T) {
	pins := newOldPINBackend()
	svc := newTestPINService(pins)

	barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
	require.NoError(t, barrierSvc.Initialize("old-pin", "passphrase"))
	require.NoError(t, barrierSvc.recordPINBinding(true))
	require.NoError(t, writeBindingRecord(barrierSvc, "garbage\n"))
	svc.SetBarrierService(barrierSvc)

	require.Error(t, svc.ChangeUserPIN("old-pin", "new-pin"))
	assert.Equal(t, "old-pin", pins.currentPIN())
	assert.True(t, barrierAcceptsPIN(t, barrierSvc, "old-pin"))
}
