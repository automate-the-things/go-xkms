package authenticator

import (
	"encoding/binary"
	"sync"
	"testing"
)

func closeRaceReport(cid uint32, cmd byte) []byte {
	pkt := make([]byte, HIDPacketSize)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = cmd
	return pkt
}

// A report that passed HandleMessage's closed check before Close ran (the
// in-flight cancel Submit hands to HandleMessage after it drops its lock)
// reaches the packet handlers after Close cleared the channel state: it must
// be dropped, not written into the cleared channel map.
func TestCTAPHIDHandler_ReportAfterCloseIsDropped(t *testing.T) {
	handler, collector := createTestHandler(t)
	const cid uint32 = 0x01000001

	if err := handler.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	for _, cmd := range []byte{CTAPHIDCancel, CTAPHIDPing, CTAPHIDInit} {
		pkt := closeRaceReport(cid, cmd)
		handler.handleInitPacket(cid, cmd, pkt)
	}
	handler.handleContPacket(cid, 0, closeRaceReport(cid, 0))

	if got := len(collector.getResponses()); got != 0 {
		t.Fatalf("expected no responses after close, got %d", got)
	}
}

// Submit and HandleMessage racing Close never write into state Close
// cleared (run with -race).
func TestCTAPHIDHandler_SubmitRacingClose(t *testing.T) {
	handler, _ := createTestHandler(t)
	const cid uint32 = 0x01000001

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			for j := 0; j < 50; j++ {
				if i%2 == 0 {
					handler.Submit(closeRaceReport(cid, CTAPHIDPing))
					handler.Submit(closeRaceReport(cid, CTAPHIDCancel))
				} else {
					handler.HandleMessage(closeRaceReport(cid, CTAPHIDCancel))
				}
			}
		}(i)
	}
	close(start)
	if err := handler.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	wg.Wait()
}
