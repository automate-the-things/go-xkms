package ca

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// deadlineTlog wraps flakyTlog and records the deadline of each revocation append.
type deadlineTlog struct {
	flakyTlog
	mu        sync.Mutex
	deadlines []time.Time
}

func (d *deadlineTlog) Append(ctx context.Context, log string, entry []byte) error {
	if log == "revocation" {
		dl, ok := ctx.Deadline()
		d.mu.Lock()
		if ok {
			d.deadlines = append(d.deadlines, dl)
		} else {
			d.deadlines = append(d.deadlines, time.Time{})
		}
		d.mu.Unlock()
	}
	return d.flakyTlog.Append(ctx, log, entry)
}

// TestTlogHook_RevocationAppendEndsBeforeClaimLapses checks that a claimed
// revocation-log append runs under a deadline that ends before its claim's
// lease does, so no other completer can take the claim over and append the
// entry a second time while it is still running.
func TestTlogHook_RevocationAppendEndsBeforeClaimLapses(t *testing.T) {
	ctx := context.Background()
	d := &deadlineTlog{}
	c := newTlogHookCAStore(t, d, storage.NewMemory())
	cert, err := c.SignCSR(ctx, tlogCSR(t, "lease.example.com"), &SignOptions{TenantID: "acme"})
	require.NoError(t, err)

	start := time.Now()
	require.NoError(t, c.Revoke(ctx, cert.SerialNumber, 1))
	require.Len(t, d.deadlines, 1)
	require.False(t, d.deadlines[0].IsZero(), "the revocation append runs without a deadline")
	require.True(t, d.deadlines[0].Before(start.Add(revocationLogClaimLease)), "the append may outlive its claim")
}

// TestTlogHook_PendingRevocationRetryWithOtherReason checks that retrying a
// log-pending revocation with another reason completes the stored record's
// append but reports the serial already revoked, and that a retry with the
// stored reason succeeds.
func TestTlogHook_PendingRevocationRetryWithOtherReason(t *testing.T) {
	ctx := context.Background()

	t.Run("other reason", func(t *testing.T) {
		fl := &flakyTlog{}
		c := newTlogHookCAStore(t, fl, storage.NewMemory())
		serial := pendingRevocation(t, c, fl, "other-reason.example.com")

		require.ErrorIs(t, c.Revoke(ctx, serial, 4), ErrAlreadyRevoked)
		require.Contains(t, fl.rec.logs, "revocation", "the stored record's pending append completes")
		revoked := fl.rec.entries[len(fl.rec.entries)-1]
		require.Equal(t, RevocationReasonName(1), revoked["reason"], "the stored reason is logged, not the retry's")
	})

	t.Run("same reason", func(t *testing.T) {
		fl := &flakyTlog{}
		c := newTlogHookCAStore(t, fl, storage.NewMemory())
		serial := pendingRevocation(t, c, fl, "same-reason.example.com")

		require.NoError(t, c.Revoke(ctx, serial, 1))
		require.Contains(t, fl.rec.logs, "revocation")
		require.ErrorIs(t, c.Revoke(ctx, serial, 1), ErrAlreadyRevoked, "a completed revocation is not revoked again")
	})
}
