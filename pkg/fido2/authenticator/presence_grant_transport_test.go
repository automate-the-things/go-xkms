package authenticator

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// A Selection grant is bound to the CTAPHID transport instance as well as the
// channel ID: every handler allocates the same first CID, so a grant left by
// one handler must not satisfy presence on another, and closing a handler
// revokes its grants.
func TestSelection_GrantBoundToTransportInstance(t *testing.T) {
	const ch = uint32(0x01000001)

	tests := []struct {
		name string
		next func(t *testing.T, old *CTAPHIDHandler, auth *Authenticator) context.Context
	}{
		{"SecondHandlerSameCID", func(t *testing.T, _ *CTAPHIDHandler, auth *Authenticator) context.Context {
			other := NewCTAPHIDHandler(auth)
			t.Cleanup(func() { _ = other.Close() })
			return other.channelContext(context.Background(), ch)
		}},
		{"BridgeRestart", func(t *testing.T, old *CTAPHIDHandler, auth *Authenticator) context.Context {
			require.NoError(t, old.Close())
			restarted := NewCTAPHIDHandler(auth)
			t.Cleanup(func() { _ = restarted.Close() })
			return restarted.channelContext(context.Background(), ch)
		}},
		{"ClosedHandlerRevokes", func(t *testing.T, old *CTAPHIDHandler, _ *Authenticator) context.Context {
			require.NoError(t, old.Close())
			return old.channelContext(context.Background(), ch)
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newSelUPHandler()
			h.auto.Store(true)
			auth := newGrantRetireAuthenticator(t, h)
			auth.SetRequireUserPresence(false)

			regToken := mintScopedToken(t, auth, PINPermissionMakeCredential, consumptionRPA)
			require.NoError(t, registerWithToken(t, auth, consumptionRPA, "grant-transport", regToken))

			first := NewCTAPHIDHandler(auth)
			t.Cleanup(func() { _ = first.Close() })
			base := h.calls.Load()

			resp, err := auth.ProcessCBORWithContext(first.channelContext(context.Background(), ch), CmdSelection, nil)
			require.NoError(t, err)
			require.Equal(t, byte(StatusOK), resp[0])
			require.Equal(t, base+1, h.calls.Load())

			ctx := tt.next(t, first, auth)
			resp, err = auth.ProcessCBORWithContext(ctx, CmdGetAssertion, grantRetireAssertionData(t, "grant-transport-ga", nil))
			require.NoError(t, err)
			require.Equal(t, byte(StatusOK), resp[0])
			require.Equal(t, base+2, h.calls.Load(), "the GetAssertion must ask for presence again")
		})
	}
}

// The grant still serves the next operation on the same handler and channel.
func TestSelection_GrantSameTransportInstance(t *testing.T) {
	const ch = uint32(0x01000001)
	h := newSelUPHandler()
	h.auto.Store(true)
	auth := newGrantRetireAuthenticator(t, h)
	auth.SetRequireUserPresence(false)

	regToken := mintScopedToken(t, auth, PINPermissionMakeCredential, consumptionRPA)
	require.NoError(t, registerWithToken(t, auth, consumptionRPA, "grant-transport-same", regToken))

	hid := NewCTAPHIDHandler(auth)
	t.Cleanup(func() { _ = hid.Close() })
	ctx := hid.channelContext(context.Background(), ch)
	base := h.calls.Load()

	resp, err := auth.ProcessCBORWithContext(ctx, CmdSelection, nil)
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])

	resp, err = auth.ProcessCBORWithContext(ctx, CmdGetAssertion, grantRetireAssertionData(t, "grant-transport-same-ga", nil))
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])
	require.Equal(t, base+1, h.calls.Load(), "the grant satisfies presence on its own handler and channel")
}
