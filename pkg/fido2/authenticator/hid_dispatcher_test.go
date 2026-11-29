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
