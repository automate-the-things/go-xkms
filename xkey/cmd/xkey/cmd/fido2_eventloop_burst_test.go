package cmd

import (
	"bytes"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator"
)

// maxPingPackets is a CTAPHID message of the largest length: one
// initialization packet and 128 continuation packets.
func maxPingPackets(cid uint32, payload []byte) [][]byte {
	initData := authenticator.HIDPacketSize - 7
	contData := authenticator.HIDPacketSize - 5
	packets := [][]byte{initPacket(cid, authenticator.CTAPHIDPing, len(payload), payload[:initData])}
	for seq, off := 0, initData; off < len(payload); seq, off = seq+1, off+contData {
		packets = append(packets, contPacket(cid, byte(seq), payload[off:min(off+contData, len(payload))]))
	}
	return packets
}

// TestEventLoop_BurstFragmentsWithBusyWorker: while the worker is held in a
// Selection presence wait, the reader takes every fragment of a
// maximum-length PING on another channel; none may be dropped, so the PING
// is echoed whole once the Selection is cancelled.
func TestEventLoop_BurstFragmentsWithBusyWorker(t *testing.T) {
	presence := &blockingPresence{started: make(chan struct{})}
	h := startEventLoopHarness(t, presence)
	defer h.stopAndWait()

	selCID := h.allocateChannel()
	pingCID := h.allocateChannel()

	const maxPayload = (authenticator.HIDPacketSize - 7) + 128*(authenticator.HIDPacketSize-5)
	payload := make([]byte, maxPayload)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	packets := maxPingPackets(pingCID, payload)
	if len(packets) != 129 {
		t.Fatalf("built %d packets, want 129", len(packets))
	}

	h.src.packets <- initPacket(selCID, authenticator.CTAPHIDCBOR, 1, []byte{authenticator.CmdSelection})
	select {
	case <-presence.started:
	case <-time.After(5 * time.Second):
		t.Fatal("Selection did not reach the presence wait")
	}

	go func() {
		for _, p := range packets {
			h.src.packets <- p
		}
		h.src.packets <- initPacket(selCID, authenticator.CTAPHIDCancel, 0, nil)
	}()

	deadline := time.After(10 * time.Second)
	for {
		select {
		case f := <-h.frames:
			if f.cid != pingCID || f.cmd == authenticator.CTAPHIDKeepalive {
				continue
			}
			if f.cmd != authenticator.CTAPHIDPing {
				t.Fatalf("PING answered with cmd=0x%02x payload=%x", f.cmd, f.payload)
			}
			if !bytes.Equal(f.payload, payload) {
				t.Fatalf("PING echo of %d bytes differs from the %d sent", len(f.payload), len(payload))
			}
			return
		case <-deadline:
			t.Fatal("no PING echo: fragments were dropped")
		}
	}
}
