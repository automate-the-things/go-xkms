//go:build tpm_simulator

package tpm2

import (
	"context"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// errPolicyCommand is the failure commandFailTransport injects.
var errPolicyCommand = errors.New("injected policy command failure")

// commandFailTransport fails every command with the code failCC and sends the
// others.
type commandFailTransport struct {
	transport.TPM
	failCC tpm2.TPMCC
}

// Send implements transport.TPM.
func (c *commandFailTransport) Send(input []byte) ([]byte, error) {
	if commandCode(input) == c.failCC {
		return nil, errPolicyCommand
	}
	return c.TPM.Send(input)
}

// TestUnseal_FailedPolicyCommandKeepsItsCause fails each command of the
// platform policy session while an object is unsealed from the backend and from
// its blobs. The caller must find both the session error and the command's own
// failure in the error, and no session or object may stay loaded.
func TestUnseal_FailedPolicyCommandKeepsItsCause(t *testing.T) {
	secret := []byte("secret behind the platform policy")
	commands := []struct {
		name     string
		code     tpm2.TPMCC
		password string
	}{
		{name: "PolicyPCR", code: tpm2.TPMCCPolicyPCR},
		{name: "PolicyAuthValue", code: tpm2.TPMCCPolicyAuthValue, password: "object-password"},
		{name: "PolicyOR", code: tpm2.TPMCCPolicyOR, password: "object-password"},
	}
	for _, command := range commands {
		t.Run(command.name, func(t *testing.T) {
			h := newSimHarness(t, nil)
			attrs := func(cn string) *types.KeyAttributes {
				var password types.Password
				if command.password != "" {
					password = mustPassword(t, []byte(command.password))
				}
				return sealedKeyAttrs(t, h, cn, true, password)
			}
			ctx := context.Background()

			stored := attrs("cause-stored")
			stored.SealData = types.NewSealData(secret)
			_, err := h.TPM.SealKey(stored, h.Backend, true)
			require.NoError(t, err)
			sealed, err := h.TPM.Seal(ctx, secret, &types.SealOptions{KeyAttributes: attrs("cause-inline")})
			require.NoError(t, err)
			require.NotEmpty(t, sealed.TPMPublic, "the unseal must take the blob path")

			unseals := map[string]func() ([]byte, error){
				"stored": func() ([]byte, error) {
					return h.TPM.UnsealKey(attrs("cause-stored"), h.Backend)
				},
				"inline": func() ([]byte, error) {
					return h.TPM.Unseal(ctx, sealed, &types.UnsealOptions{KeyAttributes: attrs("cause-inline")})
				},
			}
			for name, unseal := range unseals {
				t.Run(name, func(t *testing.T) {
					sim := h.TPM.transport
					t.Cleanup(func() { h.TPM.transport = sim })
					loaded := loadedHandles(t, sim)

					h.TPM.transport = &commandFailTransport{TPM: sim, failCC: command.code}
					got, err := unseal()
					h.TPM.transport = sim
					require.ErrorIs(t, err, ErrPlatformPolicySession)
					require.ErrorIs(t, err, errPolicyCommand, "the command's failure must stay in the chain")
					require.ErrorContains(t, err, command.name+" execute")
					require.Empty(t, got)
					require.Equal(t, loaded, loadedHandles(t, sim))

					got, err = unseal()
					require.NoError(t, err)
					require.Equal(t, secret, got)
				})
			}
		})
	}
}
