package authenticator

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHIDDispatcher_CloseEndsPendingPresenceRequest(t *testing.T) {
	t.Parallel()
	d := newSelHIDDevice(t)
	disp := NewHIDDispatcher(d.hid, 4)

	disp.Dispatch(selHIDPacket(d.cid, CTAPHIDCBOR, []byte{CmdSelection}))
	d.up.waitStarted(t)

	closed := make(chan struct{})
	go func() {
		disp.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return while Selection waited for presence")
	}

	status, ok := d.cborStatus()
	require.True(t, ok, "the pending Selection must have ended before Close returned")
	require.Equal(t, byte(StatusKeepaliveCancel), status)

	calls := d.up.calls.Load()
	disp.Dispatch(selHIDPacket(d.cid, CTAPHIDCBOR, []byte{CmdSelection}))
	disp.Close()
	require.Equal(t, calls, d.up.calls.Load(), "a closed dispatcher must start no command")
}

// A CTAPHID_CANCEL dispatched while Selection waits for presence returns at
// once (the handler lock is free during the wait) and ends that command with
// KEEPALIVE_CANCEL; the dispatcher keeps serving the channel after it.
func TestHIDDispatcher_CancelDuringPresenceWaitReturnsAtOnce(t *testing.T) {
	t.Parallel()
	d := newSelHIDDevice(t)
	disp := NewHIDDispatcher(d.hid, 4)
	t.Cleanup(disp.Close)

	disp.Dispatch(selHIDPacket(d.cid, CTAPHIDCBOR, []byte{CmdSelection}))
	d.up.waitStarted(t)

	dispatched := make(chan struct{})
	go func() {
		disp.Dispatch(selHIDPacket(d.cid, CTAPHIDCancel, nil))
		close(dispatched)
	}()
	select {
	case <-dispatched:
	case <-time.After(2 * time.Second):
		t.Fatal("CANCEL blocked while Selection waited for presence")
	}
	require.Eventually(t, func() bool {
		status, ok := d.cborStatus()
		return ok && status == StatusKeepaliveCancel
	}, 5*time.Second, 10*time.Millisecond)

	d.probe.mu.Lock()
	d.probe.pkts = nil
	d.probe.mu.Unlock()
	d.up.auto.Store(true)
	disp.Dispatch(selHIDPacket(d.cid, CTAPHIDCBOR, []byte{CmdSelection}))
	require.Eventually(t, func() bool {
		status, ok := d.cborStatus()
		return ok && status == StatusOK
	}, 5*time.Second, 10*time.Millisecond)
}
