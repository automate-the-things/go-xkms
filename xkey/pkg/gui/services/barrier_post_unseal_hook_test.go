package services

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errTestAuditSink = errors.New("test: audit sink unavailable")

// sealedBarrierAfterRestart initializes and seals a barrier in dir and
// returns a fresh service over it, as a restarted process sees it.
func sealedBarrierAfterRestart(t *testing.T, password string) *BarrierService {
	t.Helper()
	dir := t.TempDir()
	svc := NewBarrierService(dir, slog.Default())
	svc.SetContext(context.Background())
	require.NoError(t, svc.Initialize(password, "passphrase"))
	require.NoError(t, svc.Seal())

	restarted := NewBarrierService(dir, slog.Default())
	restarted.SetContext(context.Background())
	return restarted
}

func TestBarrierService_ManualUnsealFailsWhenPostUnsealHookFails(t *testing.T) {
	const password = "barrier-credential"
	svc := sealedBarrierAfterRestart(t, password)

	hookErr := errTestAuditSink
	calls := 0
	svc.SetPostUnsealHook(func() error {
		calls++
		return hookErr
	})

	err := svc.Unseal(password, "passphrase")
	require.ErrorIs(t, err, errTestAuditSink)
	assert.False(t, svc.IsUnsealed(), "a failed post-unseal hook must leave the barrier unavailable")

	hookErr = nil
	require.NoError(t, svc.Unseal(password, "passphrase"))
	assert.Equal(t, 2, calls, "a retry after a failed hook must run the hook again")
	assert.True(t, svc.IsUnsealed())
}

func TestAppLockService_UnlockStaysLockedWhenPostUnsealHookFails(t *testing.T) {
	const pin = "my-password"
	svc := sealedBarrierAfterRestart(t, pin)

	hookErr := errTestAuditSink
	svc.SetPostUnsealHook(func() error { return hookErr })

	appLock := NewAppLockService(NewPINService(), svc)
	appLock.SetBarrierStrategy("passphrase")
	appLock.SetContext(context.Background())
	appLock.LockForStartup()

	err := appLock.Unlock(pin)
	require.ErrorIs(t, err, errTestAuditSink)
	assert.NotErrorIs(t, err, ErrAppLockPINInvalid, "a hook failure is not a wrong PIN")
	assert.True(t, appLock.IsLocked(), "the app lock must stay closed when the post-unseal hook fails")
	assert.False(t, svc.IsUnsealed())

	hookErr = nil
	require.NoError(t, appLock.Unlock(pin))
	assert.False(t, appLock.IsLocked())
	assert.True(t, svc.IsUnsealed())
}
