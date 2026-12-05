package authenticator

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestSelection_GrantStaysOnTouchedHIDHandler covers the Codex P1 on #2296:
// two CTAPHID handlers in front of one authenticator allocate channel IDs
// from the same start, so a touch approved on one must not satisfy a
// MakeCredential that arrives on the same channel ID of the other.
func TestSelection_GrantStaysOnTouchedHIDHandler(t *testing.T) {
	t.Parallel()
	d := newSelHIDDevice(t)
	d.up.auto.Store(true)

	other := &selHIDDevice{up: d.up, probe: &selProbe{}}
	other.hid = NewCTAPHIDHandler(d.hid.Authenticator())
	other.hid.SetResponseHandler(other.probe.add)
	t.Cleanup(func() { _ = other.hid.Close() })
	nonce := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	other.hid.HandleMessage(selHIDPacket(CIDBroadcast, CTAPHIDInit, nonce))
	resp, ok := other.probe.first(CIDBroadcast, CTAPHIDInit)
	require.True(t, ok, "no INIT response")
	other.cid = binary.BigEndian.Uint32(resp[8:12])
	require.Equal(t, d.cid, other.cid, "precondition: both handlers allocate the same channel ID")

	<-d.sendSelection()
	status, ok := d.cborStatus()
	require.True(t, ok)
	require.Equal(t, byte(StatusOK), status)

	sendSelHIDMessage(other.hid, other.cid, CTAPHIDCBOR,
		append([]byte{CmdMakeCredential}, selMakeCredentialData(t, false)...))
	require.Equal(t, byte(StatusOK), firstCBORStatus(t, other.probe, other.cid))
	require.Equal(t, int32(2), d.up.calls.Load(),
		"MakeCredential on the other handler must ask for fresh presence")
}

// lateApprover answers presence only after the wait context ends, and then
// approves: a slow UI that reports the touch after the deadline.
type lateApprover struct{}

func (lateApprover) RequestUserPresence(ctx context.Context, _ *UserPresenceRequest) (*UserPresenceResult, error) {
	<-ctx.Done()
	return &UserPresenceResult{Approved: true}, nil
}

func (lateApprover) RequestUserVerification(context.Context, *UserVerificationRequest) (*UserVerificationResult, error) {
	return nil, ErrUserVerificationDenied
}

// TestSelection_LateApprovalLeavesNoGrant covers the Codex P1 on #2296: an
// approval the handler reports after the presence timeout or the host's
// cancel answers the timeout or cancel status and records no grant.
func TestSelection_LateApprovalLeavesNoGrant(t *testing.T) {
	t.Parallel()
	const ch1 = uint32(0x01000001)

	tests := []struct {
		name   string
		cancel bool
		want   error
	}{
		{"AfterDeadline", false, ErrUserPresenceTimeout},
		{"AfterCancel", true, context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			config := DefaultConfig()
			config.Storage = NewMemoryStorage()
			config.UserPresenceHandler = lateApprover{}
			config.UserPresenceTimeout = 30 * time.Millisecond
			if tt.cancel {
				config.UserPresenceTimeout = time.Minute
			}
			a, err := NewAuthenticator(config)
			require.NoError(t, err)
			t.Cleanup(func() { _ = a.Close() })

			ctx, cancel := context.WithCancel(WithCTAPHIDChannel(context.Background(), ch1))
			defer cancel()
			if tt.cancel {
				time.AfterFunc(30*time.Millisecond, cancel)
			}
			err = a.waitForSelectionPresence(ctx, "", "", "", PresenceOperationSelect)
			require.ErrorIs(t, err, tt.want)
			require.False(t, a.consumePresenceGrant(WithCTAPHIDChannel(context.Background(), ch1)),
				"a late approval must leave no grant")
		})
	}
}

// sendSelHIDMessage sends payload as one CTAPHID message, split into an
// initialization packet and continuation packets.
func sendSelHIDMessage(h *CTAPHIDHandler, cid uint32, cmd byte, payload []byte) {
	n := min(HIDPacketSize-7, len(payload))
	pkt := selHIDPacket(cid, cmd, payload[:n])
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(payload)))
	h.HandleMessage(pkt)
	rest := payload[n:]
	for seq := byte(0); len(rest) > 0; seq++ {
		cont := make([]byte, HIDPacketSize)
		binary.BigEndian.PutUint32(cont[0:4], cid)
		cont[4] = seq
		rest = rest[copy(cont[5:], rest):]
		h.HandleMessage(cont)
	}
}

// firstCBORStatus returns the CTAP status byte of the first CBOR response on
// cid; the response may span several packets.
func firstCBORStatus(t *testing.T, p *selProbe, cid uint32) byte {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pkt := range p.pkts {
		if binary.BigEndian.Uint32(pkt[0:4]) == cid && pkt[4] == CTAPHIDCBOR {
			return pkt[7]
		}
	}
	t.Fatal("no CBOR response")
	return 0
}
