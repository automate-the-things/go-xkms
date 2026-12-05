package services

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hookPINBackend runs onChange inside ChangeUserPIN, between the barrier
// re-wrap and the PIN service's decision.
type hookPINBackend struct {
	*mockPINBackend
	onChange func()
}

func (b *hookPINBackend) ChangeUserPIN(currentUserPIN, newUserPIN string) error {
	if b.onChange != nil {
		b.onChange()
	}
	return b.mockPINBackend.ChangeUserPIN(currentUserPIN, newUserPIN)
}

// requireBarrierOpensWith seals barrierSvc and proves a fresh service on the
// same directory unseals under password.
func requireBarrierOpensWith(t *testing.T, barrierSvc *BarrierService, password string) {
	t.Helper()
	barrierSvc.SetAuditLogger(&failingBarrierAuditLogger{err: nil})
	if !barrierSvc.IsSealed() {
		require.NoError(t, barrierSvc.Seal())
	}
	fresh := NewBarrierService(barrierSvc.configDir, slog.Default())
	require.NoError(t, fresh.Unseal(password, "passphrase"))
}

// A PIN backend that installs the new PIN and then fails a follow-up step
// reports the commit; the barrier stays on the new PIN with it.
func TestPINService_ChangeUserPIN_PINCommittedThenFailedKeepsBarrierOnNewPIN(t *testing.T) {
	errTest := errors.New("test: fido2 hash cache failed")
	backend := &mockPINBackend{
		strategy:      qrdbsdk.PINStrategyTPM2,
		userPINSet:    true,
		changeUserErr: &xkms.PINChangeCommittedError{Err: errTest},
	}
	svc := newTestPINService(backend)
	barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
	require.NoError(t, barrierSvc.Initialize("old-pin", "passphrase"))
	svc.SetBarrierService(barrierSvc)

	err := svc.ChangeUserPIN("old-pin", "new-pin")
	require.ErrorIs(t, err, errTest)
	requireBarrierOpensWith(t, barrierSvc, "new-pin")
}

// A barrier re-wrap that persists and then fails its audit write still
// commits the PIN, so both move to the new PIN; the audit failure is reported.
func TestPINService_ChangeUserPIN_BarrierCommittedThenFailedStillCommitsPIN(t *testing.T) {
	backend := &mockPINBackend{strategy: qrdbsdk.PINStrategySoftware, userPINSet: true}
	svc := newTestPINService(backend)
	barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
	require.NoError(t, barrierSvc.Initialize("old-pin", "passphrase"))
	svc.SetBarrierService(barrierSvc)
	auditErr := errors.New("audit store unavailable")
	barrierSvc.SetAuditLogger(&failingBarrierAuditLogger{err: auditErr})

	err := svc.ChangeUserPIN("old-pin", "new-pin")
	require.ErrorIs(t, err, auditErr)
	assert.Equal(t, int32(1), backend.changeUserCalls.Load(), "the PIN must follow a committed barrier re-wrap")
	requireBarrierOpensWith(t, barrierSvc, "new-pin")
}

// An auto-lock that fires while the PIN backend decides waits for the
// credential change: a refused PIN still rolls the barrier back to the old PIN.
func TestPINService_ChangeUserPIN_SealWaitsForRollback(t *testing.T) {
	errTest := errors.New("test: change user pin refused")
	barrierSvc := NewBarrierService(t.TempDir(), slog.Default())
	require.NoError(t, barrierSvc.Initialize("old-pin", "passphrase"))

	sealed := make(chan error, 1)
	backend := &hookPINBackend{
		mockPINBackend: &mockPINBackend{strategy: qrdbsdk.PINStrategySoftware, userPINSet: true, changeUserErr: errTest},
		onChange: func() {
			go func() { sealed <- barrierSvc.Seal() }()
			time.Sleep(100 * time.Millisecond)
		},
	}
	svc := newTestPINService(backend)
	svc.SetBarrierService(barrierSvc)

	err := svc.ChangeUserPIN("old-pin", "new-pin")
	require.ErrorIs(t, err, errTest)
	assert.NotErrorIs(t, err, ErrBarrierResealFailed, "the rollback must run on an unsealed barrier")
	require.NoError(t, <-sealed)
	requireBarrierOpensWith(t, barrierSvc, "old-pin")
}
