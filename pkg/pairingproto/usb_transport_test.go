// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build usb

package pairingproto

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/gousb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewUSBTransport_DefaultConfig(t *testing.T) {
	transport, err := NewUSBTransport(nil)
	require.NoError(t, err)
	require.NotNil(t, transport)

	assert.Equal(t, DefaultUSBOperationTimeout, transport.cfg.OperationTimeout)
	assert.NotNil(t, transport.cfg.Logger)
	assert.False(t, transport.IsConnected())
}

func TestNewUSBTransport_CustomConfig(t *testing.T) {
	cfg := &USBTransportConfig{
		OperationTimeout: 30_000_000_000, // 30s
	}

	transport, err := NewUSBTransport(cfg)
	require.NoError(t, err)
	require.NotNil(t, transport)

	assert.Equal(t, cfg.OperationTimeout, transport.cfg.OperationTimeout)
}

func TestNewUSBTransport_NegativeTimeoutIsDefault(t *testing.T) {
	transport, err := NewUSBTransport(&USBTransportConfig{OperationTimeout: -time.Second})
	require.NoError(t, err)

	assert.Equal(t, DefaultUSBOperationTimeout, transport.cfg.OperationTimeout)
}

func TestUSBTransport_NotConnected(t *testing.T) {
	transport, err := NewUSBTransport(nil)
	require.NoError(t, err)

	assert.False(t, transport.IsConnected())

	// Send should fail when not connected.
	err = transport.Send(t.Context(), []byte("test"))
	assert.ErrorIs(t, err, ErrNotConnected)

	// Receive should fail when not connected.
	_, err = transport.Receive(t.Context())
	assert.ErrorIs(t, err, ErrNotConnected)

	// SendAndReceive should fail when not connected.
	_, err = transport.SendAndReceive(t.Context(), []byte("test"))
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestUSBTransport_Close(t *testing.T) {
	transport, err := NewUSBTransport(nil)
	require.NoError(t, err)

	// Close should succeed even when not connected.
	err = transport.Close()
	assert.NoError(t, err)

	// Double close should not error.
	err = transport.Close()
	assert.NoError(t, err)

	// Operations after close should return ErrBackendClosed.
	err = transport.Send(t.Context(), []byte("test"))
	assert.ErrorIs(t, err, ErrBackendClosed)

	_, err = transport.Receive(t.Context())
	assert.ErrorIs(t, err, ErrBackendClosed)
}

func TestUSBTransport_MessageTooLarge(t *testing.T) {
	transport, err := NewUSBTransport(nil)
	require.NoError(t, err)

	// Force connected state for this test.
	transport.connected.Store(true)

	largeMessage := make([]byte, MaxUSBMessageSize+1)
	err = transport.Send(t.Context(), largeMessage)
	assert.ErrorIs(t, err, ErrProtocolError)
	assert.ErrorIs(t, err, ErrMessageTooLarge)
}

// Refusals of the fake device, the rules gousb enforces on the real one.
var (
	errFakeConfigOpen  = errors.New("can't release the device, it has an open config")
	errFakeDeviceOpen  = errors.New("Context.Close called while a device is still open")
	errFakeIntfClaimed = errors.New("failed to release config, interfaces are still open")
)

// fakeUSB is a phone in accessory mode. It records the order in which its
// handles close and, like gousb, refuses to close a configuration with a
// claimed interface, a device with an open configuration and a context with
// an open device.
type fakeUSB struct {
	in  usbInEndpoint
	out usbOutEndpoint

	// onOpen, when set, runs while the device is being opened.
	onOpen func()

	mu     sync.Mutex
	open   map[string]bool
	closed []string
}

func newFakeUSB() *fakeUSB {
	return &fakeUSB{
		in:   &fakeInEndpoint{},
		out:  &fakeOutEndpoint{failAfter: -1},
		open: make(map[string]bool),
	}
}

func (f *fakeUSB) acquire(handle string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.open[handle] = true
}

// release closes handle unless inner, the handle opened from it, is open.
func (f *fakeUSB) release(handle, inner string, refusal error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.open[inner] {
		return refusal
	}
	delete(f.open, handle)
	f.closed = append(f.closed, handle)
	return nil
}

func (f *fakeUSB) stillOpen() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.open)
}

func (f *fakeUSB) closeOrder() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.closed)
}

func (f *fakeUSB) newContext() usbContext {
	f.acquire("context")
	return fakeUSBContext{f}
}

type (
	fakeUSBContext   struct{ usb *fakeUSB }
	fakeUSBDevice    struct{ usb *fakeUSB }
	fakeUSBConfig    struct{ usb *fakeUSB }
	fakeUSBInterface struct{ usb *fakeUSB }
)

func (c fakeUSBContext) openAccessory(*slog.Logger) (usbDevice, error) {
	if c.usb.onOpen != nil {
		c.usb.onOpen()
	}
	c.usb.acquire("device")
	return fakeUSBDevice(c), nil
}

func (c fakeUSBContext) switchToAOA(*slog.Logger) error { return ErrDeviceNotFound }

func (c fakeUSBContext) Close() error {
	return c.usb.release("context", "device", errFakeDeviceOpen)
}

func (d fakeUSBDevice) SetAutoDetach(bool) error { return nil }

func (d fakeUSBDevice) config(int) (usbConfig, error) {
	d.usb.acquire("config")
	return fakeUSBConfig(d), nil
}

func (d fakeUSBDevice) Close() error {
	return d.usb.release("device", "config", errFakeConfigOpen)
}

func (c fakeUSBConfig) claim(int, int) (usbInterface, error) {
	c.usb.acquire("interface")
	return fakeUSBInterface(c), nil
}

func (c fakeUSBConfig) Close() error {
	return c.usb.release("config", "interface", errFakeIntfClaimed)
}

func (i fakeUSBInterface) endpoints(*slog.Logger) (usbInEndpoint, usbOutEndpoint) {
	return i.usb.in, i.usb.out
}

func (i fakeUSBInterface) Close() {
	_ = i.usb.release("interface", "", nil)
}

// newFakeUSBTransport returns a disconnected transport over usb.
func newFakeUSBTransport(t *testing.T, usb *fakeUSB) *USBTransport {
	t.Helper()

	transport, err := NewUSBTransport(&USBTransportConfig{Logger: slog.New(slog.DiscardHandler)})
	require.NoError(t, err)
	transport.newContext = usb.newContext
	return transport
}

// TestUSBTransport_CloseAfterConnect connects and closes twice, each time with
// a new transport on the same phone.
func TestUSBTransport_CloseAfterConnect(t *testing.T) {
	usb := newFakeUSB()
	want := []string{"interface", "config", "device", "context"}

	for cycle := 1; cycle <= 2; cycle++ {
		usb.closed = nil
		transport := newFakeUSBTransport(t, usb)

		require.NoError(t, transport.Connect(t.Context()), "cycle %d", cycle)
		assert.True(t, transport.IsConnected(), "cycle %d", cycle)

		assert.NoError(t, transport.Close(), "cycle %d", cycle)
		assert.False(t, transport.IsConnected(), "cycle %d", cycle)
		assert.Equal(t, want, usb.closeOrder(), "cycle %d", cycle)
		assert.Zero(t, usb.stillOpen(), "cycle %d: a handle was left open", cycle)
	}
}

// TestUSBTransport_CloseDuringConnect closes the transport while Connect is
// opening the device: whatever Connect opened must be closed again.
func TestUSBTransport_CloseDuringConnect(t *testing.T) {
	usb := newFakeUSB()
	opening, proceed := make(chan struct{}), make(chan struct{})
	usb.onOpen = func() {
		close(opening)
		<-proceed
	}
	transport := newFakeUSBTransport(t, usb)

	connectErr, closeErr := make(chan error, 1), make(chan error, 1)
	go func() { connectErr <- transport.Connect(context.Background()) }()
	<-opening
	go func() { closeErr <- transport.Close() }()
	// Close marks the transport closed before it waits for anything.
	require.Eventually(t, transport.closed.Load, 10*time.Second, time.Millisecond)
	close(proceed)

	assert.ErrorIs(t, <-connectErr, ErrBackendClosed)
	assert.NoError(t, <-closeErr)
	assert.False(t, transport.IsConnected())
	assert.Equal(t, []string{"interface", "config", "device", "context"}, usb.closeOrder())
	assert.Zero(t, usb.stillOpen(), "a handle was left open")
}

// stalledEndpoint is an endpoint of a phone that went silent: it transfers
// data, then blocks until the transfer is cancelled, as gousb does.
type stalledEndpoint struct {
	data  []byte
	calls int

	// onCancel, when set, runs after the cancellation, before the transfer
	// returns.
	onCancel func()
}

func (e *stalledEndpoint) transfer(ctx context.Context, p []byte) (int, error) {
	e.calls++
	if len(e.data) > 0 {
		n := copy(p, e.data)
		e.data = e.data[n:]
		return n, nil
	}
	<-ctx.Done()
	if e.onCancel != nil {
		e.onCancel()
	}
	return 0, gousb.TransferCancelled
}

func (e *stalledEndpoint) ReadContext(ctx context.Context, p []byte) (int, error) {
	return e.transfer(ctx, p)
}

func (e *stalledEndpoint) WriteContext(ctx context.Context, p []byte) (int, error) {
	return e.transfer(ctx, p)
}

func usbReceive(ctx context.Context, transport *USBTransport) error {
	_, err := transport.Receive(ctx)
	return err
}

func usbSend(ctx context.Context, transport *USBTransport) error {
	return transport.Send(ctx, []byte("ping"))
}

func usbSendAndReceive(ctx context.Context, transport *USBTransport) error {
	_, err := transport.SendAndReceive(ctx, []byte("ping"))
	return err
}

// assertUSBTransportSpent checks the state after an operation was cut short:
// the frame boundary is lost, so the transport is disconnected and refuses
// further operations without touching the endpoints.
func assertUSBTransportSpent(t *testing.T, transport *USBTransport, in, out *stalledEndpoint) {
	t.Helper()

	assert.False(t, transport.IsConnected())
	reads, writes := in.calls, out.calls
	assert.ErrorIs(t, usbReceive(context.Background(), transport), ErrNotConnected)
	assert.ErrorIs(t, usbSend(context.Background(), transport), ErrNotConnected)
	assert.Equal(t, reads, in.calls, "a read on a transport without framing")
	assert.Equal(t, writes, out.calls, "a write on a transport without framing")
	assert.NoError(t, transport.Close())
}

// TestUSBTransport_OperationTimeout runs each operation without a deadline of
// the caller's against a silent phone. The synctest bubble also fails the
// test when an operation leaves a goroutine behind.
func TestUSBTransport_OperationTimeout(t *testing.T) {
	pingFrame := func() []byte { return []byte("\x00\x04ping") }

	tests := []struct {
		name string
		in   []byte
		out  bool // the phone takes the outgoing frame
		op   func(context.Context, *USBTransport) error
	}{
		{name: "receive, silent phone", op: usbReceive},
		{name: "receive, half a header", in: []byte{0x00}, op: usbReceive},
		{name: "receive, half a payload", in: []byte{0x00, 0x08, 1, 2, 3}, op: usbReceive},
		{name: "send, phone does not read", op: usbSend},
		{name: "send and receive, no answer", out: true, op: usbSendAndReceive},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				in, out := &stalledEndpoint{data: tt.in}, &stalledEndpoint{}
				if tt.out {
					// Accepts exactly one frame, then stalls.
					out.data = pingFrame()
				}
				transport := newConnectedUSBTransport(t, in, out)

				start := time.Now()
				err := tt.op(context.Background(), transport)

				assert.ErrorIs(t, err, ErrTimeout)
				assert.Equal(t, DefaultUSBOperationTimeout, time.Since(start))
				assertUSBTransportSpent(t, transport, in, out)
			})
		})
	}
}

// TestUSBTransport_CallerContextWins checks that the caller's context ends an
// operation with its own error when it ends before the operation timeout.
func TestUSBTransport_CallerContextWins(t *testing.T) {
	const early = DefaultUSBOperationTimeout / 4

	contexts := []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
		want error
	}{
		{"earlier deadline", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), early)
		}, context.DeadlineExceeded},
		{"cancelled", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(early, cancel)
			return ctx, cancel
		}, context.Canceled},
	}
	ops := map[string]func(context.Context, *USBTransport) error{"receive": usbReceive, "send": usbSend}

	for _, tt := range contexts {
		for name, op := range ops {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					in, out := &stalledEndpoint{}, &stalledEndpoint{}
					transport := newConnectedUSBTransport(t, in, out)
					ctx, cancel := tt.ctx()
					defer cancel()

					start := time.Now()
					err := op(ctx, transport)

					assert.ErrorIs(t, err, tt.want)
					assert.ErrorIs(t, err, ErrConnectionFailed)
					assert.NotErrorIs(t, err, ErrTimeout)
					assert.Equal(t, early, time.Since(start))
					assertUSBTransportSpent(t, transport, in, out)
				})
			})
		}
	}
}

// TestUSBTransport_LaterCallerDeadline checks that a caller's deadline after
// the operation timeout does not extend the operation.
func TestUSBTransport_LaterCallerDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		in, out := &stalledEndpoint{}, &stalledEndpoint{}
		transport := newConnectedUSBTransport(t, in, out)
		ctx, cancel := context.WithTimeout(context.Background(), 2*DefaultUSBOperationTimeout)
		defer cancel()

		start := time.Now()
		assert.ErrorIs(t, usbReceive(ctx, transport), ErrTimeout)
		assert.Equal(t, DefaultUSBOperationTimeout, time.Since(start))
	})
}

// TestUSBTransport_CloseEndsOperation closes the transport while an operation
// waits for the phone. The transfer must end before any handle closes: libusb
// does not allow a device to close under a transfer.
func TestUSBTransport_CloseEndsOperation(t *testing.T) {
	for name, op := range map[string]func(context.Context, *USBTransport) error{
		"receive": usbReceive, "send": usbSend,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				usb := newFakeUSB()
				endpoint := &stalledEndpoint{}
				endpoint.onCancel = func() {
					// Give Close the time to go ahead of the transfer.
					time.Sleep(time.Second)
					assert.Empty(t, usb.closeOrder(), "a handle closed under a transfer")
				}
				usb.in, usb.out = endpoint, endpoint
				transport := newFakeUSBTransport(t, usb)
				require.NoError(t, transport.Connect(t.Context()))

				start := time.Now()
				result := make(chan error, 1)
				go func() { result <- op(context.Background(), transport) }()
				synctest.Wait()

				require.NoError(t, transport.Close())
				assert.ErrorIs(t, <-result, ErrBackendClosed)
				assert.Equal(t, time.Second, time.Since(start), "Close waited for more than the cancelled transfer")
				assert.Zero(t, usb.stillOpen())
			})
		})
	}
}
