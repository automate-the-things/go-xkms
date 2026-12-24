package authenticator

import (
	"encoding/binary"
	"sync"
)

// HIDDispatcher feeds HID packets from one reader to a CTAPHIDHandler on its
// own goroutine, so the reader keeps reading while a command waits for the
// user, and a CTAPHID_CANCEL reaches the command of its channel whether that
// command is still queued or already running.
type HIDDispatcher struct {
	h    *CTAPHIDHandler
	work chan []byte
	stop chan struct{}
	done chan struct{}
	once sync.Once

	mu sync.Mutex
	// busy counts the packets of each channel that are queued or being handled.
	busy map[uint32]int
}

// NewHIDDispatcher starts a dispatcher with room for queue pending packets.
func NewHIDDispatcher(h *CTAPHIDHandler, queue int) *HIDDispatcher {
	if queue < 1 {
		queue = 1
	}
	d := &HIDDispatcher{
		h:    h,
		work: make(chan []byte, queue),
		stop: make(chan struct{}),
		done: make(chan struct{}),
		busy: make(map[uint32]int),
	}
	go d.run()
	return d
}

// Dispatch hands one packet to the handler. It returns before the command
// completes and blocks only while the queue is full.
func (d *HIDDispatcher) Dispatch(packet []byte) {
	select {
	case <-d.stop:
		return
	default:
	}
	if len(packet) < HIDPacketSize {
		d.h.HandleMessage(packet)
		return
	}
	cid := binary.BigEndian.Uint32(packet[0:4])

	d.mu.Lock()
	if packet[4] == CTAPHIDCancel {
		pending := d.busy[cid] > 0
		if pending {
			d.h.cancelChannel(cid)
		}
		d.mu.Unlock()
		if !pending {
			d.h.HandleMessage(packet)
		}
		return
	}
	d.busy[cid]++
	d.mu.Unlock()

	select {
	case d.work <- append([]byte(nil), packet...):
	case <-d.stop:
	}
}

// Close stops the dispatcher, cancels the command being handled and returns
// once the worker has finished with the handler.
func (d *HIDDispatcher) Close() {
	d.once.Do(func() {
		close(d.stop)
		d.h.stopCommands()
	})
	<-d.done
}

func (d *HIDDispatcher) run() {
	defer close(d.done)
	for {
		select {
		case <-d.stop:
			return
		case packet := <-d.work:
			select {
			case <-d.stop:
				return
			default:
			}
			d.h.HandleMessage(packet)
			cid := binary.BigEndian.Uint32(packet[0:4])
			d.mu.Lock()
			d.busy[cid]--
			if d.busy[cid] <= 0 {
				delete(d.busy, cid)
				d.h.disarmCancel(cid)
			}
			d.mu.Unlock()
		}
	}
}

// cancelChannel cancels the running command of cid, or arms the cancel for
// the next command of cid when none is running yet. Dispatch calls it with
// d.mu held; the lock order is d.mu, then h.mu. It does not wait on a
// presence prompt: processCBORCommandLocked releases h.mu while the
// authenticator runs the command and while a GetAssertion deferral waits.
func (h *CTAPHIDHandler) cancelChannel(cid uint32) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cancelCBOR != nil && h.cborCID == cid {
		h.cancelCBOR()
		h.cancelCBOR = nil
	} else {
		if h.cancelArmed == nil {
			h.cancelArmed = make(map[uint32]bool)
		}
		h.cancelArmed[cid] = true
	}
}

// disarmCancel drops an armed cancel once cid has no packet left in flight.
func (h *CTAPHIDHandler) disarmCancel(cid uint32) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.cancelArmed, cid)
}

// stopCommands cancels the running CBOR command and every later one.
func (h *CTAPHIDHandler) stopCommands() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopped = true
	if h.cancelCBOR != nil {
		h.cancelCBOR()
		h.cancelCBOR = nil
	}
}
