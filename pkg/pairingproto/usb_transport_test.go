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
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"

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
