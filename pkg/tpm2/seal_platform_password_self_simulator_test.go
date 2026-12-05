//go:build tpm_simulator

package tpm2

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestPlatformPassword_ReadsSelfReferencingObject covers the Codex P0 on
// #2296: PlatformPassword.Create under the platform policy makes the sealed
// object's own Password the PlatformPassword itself. Reading it must open
// the object through its platform policy, not resolve that password again
// (which recursed without end).
func TestPlatformPassword_ReadsSelfReferencingObject(t *testing.T) {
	h := newSimHarness(t, nil)

	attrs := sealedKeyAttrs(t, h, "platform-password-self", true, mustPassword(t, []byte("platform-secret")))
	pp := NewPlatformPassword(h.Logger, h.TPM, attrs, h.Backend).(*PlatformPassword)
	require.NoError(t, pp.Create())
	require.Same(t, pp, attrs.Password, "precondition: the object's password is the PlatformPassword")

	type result struct {
		got []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		got, err := pp.read()
		done <- result{got: got, err: err}
	}()
	select {
	case r := <-done:
		require.NoError(t, r.err)
		require.NotEmpty(t, r.got)
		again, err := pp.read()
		require.NoError(t, err)
		require.Equal(t, r.got, again, "the sealed platform secret reads back the same")
	case <-time.After(60 * time.Second):
		t.Fatal("reading a self-referencing PlatformPassword did not return")
	}
}
