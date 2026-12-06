package authenticator

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// newSubmitDevice returns a CTAPHID device with two allocated channels.
func newSubmitDevice(t *testing.T) (*selHIDDevice, uint32) {
	t.Helper()
	d := newSelHIDDevice(t)
	d.hid.HandleMessage(selHIDPacket(CIDBroadcast, CTAPHIDInit, []byte{9, 9, 9, 9, 9, 9, 9, 9}))
	return d, d.cid + 1
}

// startSubmittedSelection submits Selection on cid and waits for its prompt.
func startSubmittedSelection(t *testing.T, d *selHIDDevice, cid uint32) {
	t.Helper()
	d.hid.Submit(selHIDPacket(cid, CTAPHIDCBOR, []byte{CmdSelection}))
	d.up.waitStarted(t)
}

func requireCBORStatus(t *testing.T, d *selHIDDevice, cid uint32, want byte) {
	t.Helper()
	require.Eventually(t, func() bool {
		resp, ok := d.probe.first(cid, CTAPHIDCBOR)
		return ok && len(resp) > 0 && resp[0] == want
	}, 3*time.Second, 5*time.Millisecond, "no CBOR status 0x%02x on 0x%08x", want, cid)
}

// Codex on #2296: a report shorter than a HID packet queued behind a busy
// command must not panic the next CTAPHID_CANCEL's queue scan.
func TestSubmit_ShortReportIsRefused(t *testing.T) {
	t.Parallel()
	d, _ := newSubmitDevice(t)
	startSubmittedSelection(t, d, d.cid)

	d.hid.Submit([]byte{})
	require.NotPanics(t, func() { d.hid.Submit(selHIDPacket(d.cid, CTAPHIDCancel, nil)) })
	requireCBORStatus(t, d, d.cid, StatusKeepaliveCancel)

	resp, ok := d.probe.first(CIDBroadcast, CTAPHIDError)
	require.True(t, ok, "the short report gets an error")
	require.Equal(t, byte(CTAPHIDErrInvalidLen), resp[0])
}

// Codex on #2296: while a command waits for presence the dispatch queue is
// bounded; reports past the bound get CTAPHID_ERR_CHANNEL_BUSY, and the
// in-flight command still takes its cancel.
func TestSubmit_QueueIsBounded(t *testing.T) {
	t.Parallel()
	d, cidB := newSubmitDevice(t)
	startSubmittedSelection(t, d, d.cid)

	for range 1024 {
		d.hid.Submit(selHIDPacket(cidB, CTAPHIDPing, []byte{1}))
	}
	resp, ok := d.probe.first(cidB, CTAPHIDError)
	require.True(t, ok, "a full queue answers channel busy")
	require.Equal(t, byte(CTAPHIDErrChannelBusy), resp[0])

	d.hid.Submit(selHIDPacket(d.cid, CTAPHIDCancel, nil))
	requireCBORStatus(t, d, d.cid, StatusKeepaliveCancel)
}

// Codex on #2296: a CTAPHID_CANCEL for a command still waiting in the
// dispatch queue cancels that command instead of queueing behind it.
func TestSubmit_CancelReachesQueuedCommand(t *testing.T) {
	t.Parallel()
	d, cidB := newSubmitDevice(t)
	startSubmittedSelection(t, d, d.cid)

	d.hid.Submit(selHIDPacket(cidB, CTAPHIDCBOR, []byte{CmdSelection}))
	d.hid.Submit(selHIDPacket(cidB, CTAPHIDCancel, nil))
	d.up.decide <- selDecision{approve: true}
	requireCBORStatus(t, d, d.cid, StatusOK)
	requireCBORStatus(t, d, cidB, StatusKeepaliveCancel)
}

// Codex on #2296: Close cancels the command in flight and returns only after
// the dispatch worker has stopped, so no report touches cleared state.
func TestClose_JoinsDispatchWorker(t *testing.T) {
	t.Parallel()
	d := newSelHIDDevice(t)
	startSubmittedSelection(t, d, d.cid)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = d.hid.Close()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return")
	}
	d.hid.dispatchMu.Lock()
	running := d.hid.dispatchRunning
	d.hid.dispatchMu.Unlock()
	require.False(t, running, "Close must join the dispatch worker")
}
