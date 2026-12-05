package server

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTenantLoginCAHolderStopped_SameHostnameAndPIDIsNotProof covers two live
// containers that share a configured hostname and each run xkms as the same
// PID in their own PID namespace: the other container's holder has a distinct
// process identity, and nothing proves it stopped, so its claim is kept.
func TestTenantLoginCAHolderStopped_SameHostnameAndPIDIsNotProof(t *testing.T) {
	host, err := os.Hostname()
	require.NoError(t, err)

	otherContainer := tenantLoginCAClaimOwner("t", "other-container-process", os.Getpid(), host)
	assert.False(t, tenantLoginCAHolderStopped(otherContainer),
		"a holder with this hostname and PID but another process identity may be live in another PID namespace")

	otherPID := tenantLoginCAClaimOwner("t", "other-container-process", 1, host)
	assert.False(t, tenantLoginCAHolderStopped(otherPID),
		"PID 1 under the same hostname may be another container's live xkms")
}
