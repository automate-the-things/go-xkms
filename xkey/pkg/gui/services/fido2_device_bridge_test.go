//go:build linux

package services

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/uhid"
	hidqueue "github.com/jeremyhahn/go-xkms/xkey/pkg/fido2hid"
)

// scriptedOutput returns its reports in order, then closes done and
// returns uhid.ErrTimeout until the test stops the reader.
type scriptedOutput struct {
	mu      sync.Mutex
	reports [][]byte
	done    chan struct{}
	once    sync.Once
}

func (o *scriptedOutput) ReadOutput() ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.reports) == 0 {
		o.once.Do(func() { close(o.done) })
		return nil, uhid.ErrTimeout
	}
	r := o.reports[0]
	o.reports = o.reports[1:]
	return r, nil
}

type recordingDevice struct {
	mu      sync.Mutex
	written [][]byte
}

func (d *recordingDevice) Write(data []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.written = append(d.written, data)
	return len(data), nil
}

func (d *recordingDevice) WriteContext(_ context.Context, data []byte) (int, error) {
	return d.Write(data)
}

func (d *recordingDevice) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.written)
}

func bridgeTestService() *FIDO2DeviceService {
	return &FIDO2DeviceService{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func hidReport(cid uint32, cmd byte) []byte {
	p := make([]byte, uhid.HIDReportSize)
	binary.BigEndian.PutUint32(p[0:4], cid)
	p[4] = cmd
	return p
}

// A host output report shorter than a HID packet is dropped by the GUI
// reader before it is tracked; it neither panics nor reaches the device.
func TestRunHIDReader_ShortReportsDropped(t *testing.T) {
	s := bridgeTestService()
	in := &scriptedOutput{
		reports: [][]byte{{0x01}, {0x01, 0x02, 0x03}, {0, 0, 0, 7, 0x91}, make([]byte, uhid.HIDReportSize-1), hidReport(7, 0x90)},
		done:    make(chan struct{}),
	}
	dev := &recordingDevice{}
	work := make(chan *hidqueue.HIDWork, 8)
	pending := hidqueue.NewHIDPending()
	stopCh := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		s.runHIDReader(context.Background(), stopCh, in, dev, work, pending)
	}()

	<-in.done
	close(stopCh)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not exit after stop")
	}

	if got := len(work); got != 1 {
		t.Fatalf("queued %d packets, want only the full report", got)
	}
	if w := <-work; len(w.Packet) != uhid.HIDReportSize {
		t.Fatalf("queued packet of %d bytes", len(w.Packet))
	}
	if dev.count() != 0 {
		t.Fatal("short report reached the device")
	}
}

// Stop with packets still queued: the worker owns the device reference it
// was started with and hands no queued packet to the device once stopCh is
// closed, even after the service's device field is cleared.
// While the worker is busy, the GUI reader queues every fragment of a
// maximum-length CTAPHID message (1 init + 128 continuation packets).
func TestRunHIDReader_KeepsMaxMessageFragments(t *testing.T) {
	s := bridgeTestService()
	reports := [][]byte{hidReport(7, 0x81)}
	for seq := 0; seq < 128; seq++ {
		reports = append(reports, hidReport(7, byte(seq)))
	}
	in := &scriptedOutput{reports: reports, done: make(chan struct{})}
	dev := &recordingDevice{}
	work := make(chan *hidqueue.HIDWork, fido2BridgeQueueSize)
	pending := hidqueue.NewHIDPending()
	stopCh := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		s.runHIDReader(context.Background(), stopCh, in, dev, work, pending)
	}()

	<-in.done
	close(stopCh)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not exit after stop")
	}

	if got := len(work); got != len(reports) {
		t.Fatalf("queued %d of %d fragments", got, len(reports))
	}
}

func TestRunHIDWorker_StopWithQueuedWork(t *testing.T) {
	s := bridgeTestService()
	dev := &recordingDevice{}
	work := make(chan *hidqueue.HIDWork, 4)
	pending := hidqueue.NewHIDPending()
	for i := uint32(1); i <= 3; i++ {
		work <- pending.Add(context.Background(), hidReport(i, 0x90))
	}
	stopCh := make(chan struct{})
	close(stopCh)
	s.device = nil

	stopped := false
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		s.runHIDWorker(stopCh, dev, work, pending, func() { stopped = true })
	}()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not exit after stop")
	}
	if !stopped {
		t.Fatal("bridge context not cancelled at stop")
	}
	if dev.count() != 0 {
		t.Fatalf("%d queued packets written after stop", dev.count())
	}
}

// Before stop, the worker writes each queued packet to its captured device.
func TestRunHIDWorker_WritesQueuedWork(t *testing.T) {
	s := bridgeTestService()
	dev := &recordingDevice{}
	work := make(chan *hidqueue.HIDWork, 4)
	pending := hidqueue.NewHIDPending()
	work <- pending.Add(context.Background(), hidReport(1, 0x90))
	work <- pending.Add(context.Background(), hidReport(2, 0x90))
	stopCh := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		s.runHIDWorker(stopCh, dev, work, pending, func() {})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for dev.count() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("queued packets not written")
		}
		time.Sleep(time.Millisecond)
	}
	close(stopCh)
	<-exited
	if pending.Cancel(hidReport(1, 0x91)) || pending.Cancel(hidReport(2, 0x91)) {
		t.Fatal("finished work still tracked")
	}
}
