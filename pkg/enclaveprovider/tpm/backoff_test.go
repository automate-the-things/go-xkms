package tpm

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-tpm/tpm2"
)

// clockedDevice is a fakeDevice that records when each TPM2_CreatePrimary
// reaches it.
type clockedDevice struct {
	*fakeDevice
	at []time.Time
}

func (d *clockedDevice) createPrimary(ctx context.Context, template tpm2.TPMTPublic) (object, error) {
	d.at = append(d.at, time.Now())
	return d.fakeDevice.createPrimary(ctx, template)
}

// busyClockedProtector is a provider with the default retries over a device
// that answers TPM2_CreatePrimary with TPM_RC_RETRY every time.
func busyClockedProtector() (*KeyProtector, *clockedDevice) {
	d := &clockedDevice{fakeDevice: newFakeDevice()}
	d.errs[cmdCreatePrimary] = slices.Repeat([]error{tpm2.TPMRCRetry}, defaultAttempts)
	return newKeyProtector(d, newFakeAllocator(), config{attempts: defaultAttempts, backoff: defaultBackoff}), d
}

// TestProtector_BackoffDoubles holds the default retries to their schedule on
// a fake clock: five attempts, 20 ms after the first and twice as long after
// each one that follows.
func TestProtector_BackoffDoubles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, d := busyClockedProtector()
		if _, err := p.Protect(t.Context(), canary(32)); !errors.Is(err, tpm2.TPMRCRetry) || !errors.Is(err, ErrCommandFailed) {
			t.Fatalf("got %v, want ErrCommandFailed wrapping TPM_RC_RETRY", err)
		}
		var waits []time.Duration
		for i := 1; i < len(d.at); i++ {
			waits = append(waits, d.at[i].Sub(d.at[i-1]))
		}
		want := []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond, 160 * time.Millisecond}
		if !slices.Equal(waits, want) {
			t.Fatalf("waited %v between the attempts, want %v", waits, want)
		}
	})
}

// TestProtector_ContextEndsDuringBackoff ends the context between two
// attempts: the call returns then, not when the back-off is over, and does
// not send the command again.
func TestProtector_ContextEndsDuringBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, d := busyClockedProtector()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := p.Protect(ctx, canary(32)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want context.DeadlineExceeded", err)
		}
		if took := time.Since(start); took != 30*time.Millisecond {
			t.Fatalf("returned after %v, want 30ms", took)
		}
		if len(d.at) != 2 {
			t.Fatalf("sent the command %d times, want 2", len(d.at))
		}
	})
}
