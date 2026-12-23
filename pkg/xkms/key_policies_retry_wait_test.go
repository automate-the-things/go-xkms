package xkms

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPolicyRetryJitter_WithinBounds checks that every retry's jittered
// wait lies in [ceiling/2, ceiling], where the ceiling doubles from 1 ms
// per attempt and is capped at maxPolicyRetryBackoff, and that the first
// attempt does not wait.
func TestPolicyRetryJitter_WithinBounds(t *testing.T) {
	assert.Zero(t, policyRetryJitter(0))
	for attempt := 1; attempt <= 12; attempt++ {
		ceiling := min(time.Millisecond<<min(attempt-1, 6), maxPolicyRetryBackoff)
		for range 500 {
			wait := policyRetryJitter(attempt)
			require.GreaterOrEqual(t, wait, ceiling/2, "attempt %d", attempt)
			require.LessOrEqual(t, wait, ceiling, "attempt %d", attempt)
		}
	}
}

// TestPolicyRetryWait_CancelledContextReturnsAtOnce checks that a retry
// under an ended request returns the context's error without waiting.
func TestPolicyRetryWait_CancelledContextReturnsAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	k := &versionedKey{backendName: "software", keyID: "aead"}
	for attempt := range 10 {
		start := time.Now()
		err := policyRetryWait(ctx, attempt, k)
		require.ErrorIs(t, err, context.Canceled)
		assert.Less(t, time.Since(start), maxPolicyRetryBackoff/2)
	}
}

// TestPolicyRetryWait_WaitsWithinCeiling checks that a retry under a live
// request returns nil after no more than its capped backoff (plus timer
// slack).
func TestPolicyRetryWait_WaitsWithinCeiling(t *testing.T) {
	k := &versionedKey{backendName: "software", keyID: "aead"}
	for attempt := 1; attempt <= 8; attempt++ {
		start := time.Now()
		require.NoError(t, policyRetryWait(context.Background(), attempt, k))
		assert.Less(t, time.Since(start), maxPolicyRetryBackoff+time.Second)
	}
}
