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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gousb"
)

// USB transport constants.
const (
	// DefaultUSBOperationTimeout is the default timeout for individual
	// send/receive operations over USB. Set to 60 seconds to account
	// for biometric verification on the phone.
	DefaultUSBOperationTimeout = 60 * time.Second

	// MaxUSBMessageSize is the maximum message payload size (65535 bytes),
	// matching the Noise protocol maximum message size (flynn/noise MaxMsgLen)
	// and the Android UsbAccessoryServer framing.
	MaxUSBMessageSize = 65535

	// usbFrameHeaderSize is the size of the 2-byte big-endian length prefix.
	usbFrameHeaderSize = 2

	// usbBulkTransferSize is the maximum size for a single USB bulk transfer.
	usbBulkTransferSize = 16384
)

// Compile-time interface check.
var _ Transport = (*USBTransport)(nil)

// usbInEndpoint is the read side of a USB bulk endpoint. It is the subset of
// *gousb.InEndpoint used by this transport, declared as an interface so the
// framing logic can be exercised without a physical device.
type usbInEndpoint interface {
	ReadContext(ctx context.Context, p []byte) (int, error)
}

// usbOutEndpoint is the write side of a USB bulk endpoint. It is the subset of
// *gousb.OutEndpoint used by this transport.
type usbOutEndpoint interface {
	WriteContext(ctx context.Context, p []byte) (int, error)
}

// usbContext is the libusb session a connection runs in. This interface and
// the three below are the part of gousb that Connect and Close use, declared
// so both can be exercised without a physical device.
type usbContext interface {
	// openAccessory opens a device that is already in AOA accessory mode.
	openAccessory(log *slog.Logger) (usbDevice, error)
	// switchToAOA asks the first AOA-capable device to enter accessory mode.
	switchToAOA(log *slog.Logger) error
	// Close fails while a device is open.
	Close() error
}

// usbDevice is an open USB device.
type usbDevice interface {
	SetAutoDetach(autodetach bool) error
	config(num int) (usbConfig, error)
	// Close fails while a configuration is open.
	Close() error
}

// usbConfig is a claimed device configuration.
type usbConfig interface {
	claim(num, alt int) (usbInterface, error)
	// Close fails while an interface is claimed.
	Close() error
}

// usbInterface is a claimed device interface.
type usbInterface interface {
	// endpoints opens the IN and OUT endpoints. One that is missing or cannot
	// be opened is nil.
	endpoints(log *slog.Logger) (usbInEndpoint, usbOutEndpoint)
	Close()
}

// gousbContext, gousbDevice, gousbConfig and gousbInterface are the gousb
// implementations of the interfaces above.
type (
	gousbContext   struct{ *gousb.Context }
	gousbDevice    struct{ *gousb.Device }
	gousbConfig    struct{ *gousb.Config }
	gousbInterface struct{ *gousb.Interface }
)

func newGousbContext() usbContext { return gousbContext{gousb.NewContext()} }

func (d gousbDevice) config(num int) (usbConfig, error) {
	cfg, err := d.Config(num)
	if err != nil {
		return nil, err
	}
	return gousbConfig{cfg}, nil
}

func (c gousbConfig) claim(num, alt int) (usbInterface, error) {
	intf, err := c.Interface(num, alt)
	if err != nil {
		return nil, err
	}
	return gousbInterface{intf}, nil
}

func (i gousbInterface) endpoints(log *slog.Logger) (in usbInEndpoint, out usbOutEndpoint) {
	for _, ep := range i.Setting.Endpoints {
		if ep.Direction == gousb.EndpointDirectionIn {
			inEP, err := i.InEndpoint(ep.Number)
			if err != nil {
				log.Error("failed to open IN endpoint", "error", err)
				continue
			}
			in = inEP
		} else {
			outEP, err := i.OutEndpoint(ep.Number)
			if err != nil {
				log.Error("failed to open OUT endpoint", "error", err)
				continue
			}
			out = outEP
		}
	}
	return in, out
}

// USBTransportConfig configures the USB transport for phone communication.
type USBTransportConfig struct {
	// OperationTimeout is the timeout of each Send and each Receive. An
	// earlier deadline of the caller's context wins. Zero or less means
	// DefaultUSBOperationTimeout.
	OperationTimeout time.Duration

	// Logger is the structured logger.
	Logger *slog.Logger
}

// DefaultUSBTransportConfig returns default configuration values.
func DefaultUSBTransportConfig() *USBTransportConfig {
	return &USBTransportConfig{
		OperationTimeout: DefaultUSBOperationTimeout,
		Logger:           slog.Default(),
	}
}

// USBTransport implements Transport over USB Accessory Mode (AOA).
// It uses 2-byte big-endian length-prefixed framing for message boundaries,
// matching the Android UsbAccessoryServer protocol.
type USBTransport struct {
	cfg *USBTransportConfig
	log *slog.Logger

	// newContext opens a libusb session; tests replace it.
	newContext func() usbContext

	// mu guards the handles below. Connect holds it throughout, so that Close
	// finds either no handle or all of them.
	mu     sync.Mutex
	usbCtx usbContext
	device usbDevice
	config usbConfig
	intf   usbInterface
	inEP   usbInEndpoint
	outEP  usbOutEndpoint

	// lifetime ends when Close begins, which cancels the operations in
	// flight; ops counts them.
	lifetime    context.Context
	endLifetime context.CancelFunc
	ops         sync.WaitGroup

	connected atomic.Bool
	closed    atomic.Bool
}

// NewUSBTransport creates a new USB transport with the given configuration.
// The transport is created in a disconnected state; call Connect to establish
// a connection to the phone.
func NewUSBTransport(cfg *USBTransportConfig) (*USBTransport, error) {
	if cfg == nil {
		cfg = DefaultUSBTransportConfig()
	}
	if cfg.OperationTimeout <= 0 {
		cfg.OperationTimeout = DefaultUSBOperationTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	lifetime, endLifetime := context.WithCancel(context.Background())
	return &USBTransport{
		cfg:         cfg,
		log:         cfg.Logger.With("component", "usb_transport"),
		newContext:  newGousbContext,
		lifetime:    lifetime,
		endLifetime: endLifetime,
	}, nil
}

// Connect enumerates USB devices, triggers AOA mode if necessary, and
// opens the bulk endpoints for communication. A Close during Connect waits
// for it; Connect then releases what it opened and returns ErrBackendClosed.
func (t *USBTransport) Connect(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.closed.Load() {
		return ErrBackendClosed
	}
	if t.connected.Load() {
		return nil
	}

	t.log.Debug("connecting to phone via USB AOA")

	usbCtx := t.newContext()

	// First, look for a device already in AOA mode.
	dev, err := usbCtx.openAccessory(t.log)
	if err != nil {
		// No AOA device found — try to switch an Android device into AOA mode.
		t.log.Debug("no AOA device found, attempting AOA switchover")
		if switchErr := usbCtx.switchToAOA(t.log); switchErr != nil {
			if closeErr := usbCtx.Close(); closeErr != nil {
				t.log.Warn("USB context close failed", "error", closeErr)
			}
			t.log.Error("AOA switchover failed", "error", switchErr)
			return ErrConnectionFailed
		}

		// Wait for the device to re-enumerate in AOA mode.
		time.Sleep(2 * time.Second)

		// Re-open the USB context after switchover.
		if closeErr := usbCtx.Close(); closeErr != nil {
			t.log.Warn("USB context close failed", "error", closeErr)
		}
		usbCtx = t.newContext()

		dev, err = usbCtx.openAccessory(t.log)
		if err != nil {
			if closeErr := usbCtx.Close(); closeErr != nil {
				t.log.Warn("USB context close failed", "error", closeErr)
			}
			t.log.Error("AOA device not found after switchover", "error", err)
			return ErrConnectionFailed
		}
	}

	// Set auto-detach kernel driver so we can claim the interface. Not
	// fatal on its own: interface claim below will fail with a clearer
	// error if a kernel driver is still attached.
	if err := dev.SetAutoDetach(true); err != nil {
		t.log.Warn("failed to set USB auto-detach", "error", err)
	}

	// Open the default configuration and claim interface 0.
	cfg, err := dev.config(1)
	if err != nil {
		devCloseErr := dev.Close()
		usbCtxCloseErr := usbCtx.Close()
		t.log.Error("failed to get USB config", "error", errors.Join(err, devCloseErr, usbCtxCloseErr))
		return ErrConnectionFailed
	}

	intf, err := cfg.claim(0, 0)
	if err != nil {
		cfgCloseErr := cfg.Close()
		devCloseErr := dev.Close()
		usbCtxCloseErr := usbCtx.Close()
		t.log.Error("failed to claim USB interface", "error", errors.Join(err, cfgCloseErr, devCloseErr, usbCtxCloseErr))
		return ErrConnectionFailed
	}

	// Find bulk IN and OUT endpoints.
	inEP, outEP := intf.endpoints(t.log)
	if inEP == nil || outEP == nil {
		intf.Close()
		cfgCloseErr := cfg.Close()
		devCloseErr := dev.Close()
		usbCtxCloseErr := usbCtx.Close()
		t.log.Error("USB AOA device missing bulk endpoints",
			"error", errors.Join(cfgCloseErr, devCloseErr, usbCtxCloseErr))
		return ErrConnectionFailed
	}

	if t.closed.Load() {
		intf.Close()
		cfgCloseErr := cfg.Close()
		devCloseErr := dev.Close()
		usbCtxCloseErr := usbCtx.Close()
		if err := errors.Join(cfgCloseErr, devCloseErr, usbCtxCloseErr); err != nil {
			t.log.Error("failed to release the USB device after close", "error", err)
		}
		return ErrBackendClosed
	}

	t.usbCtx = usbCtx
	t.device = dev
	t.config = cfg
	t.intf = intf
	t.inEP = inEP
	t.outEP = outEP
	t.connected.Store(true)
	t.log.Info("connected to phone via USB AOA")
	return nil
}

// openAccessory searches for a USB device already in AOA accessory mode.
func (c gousbContext) openAccessory(log *slog.Logger) (usbDevice, error) {
	devs, err := c.OpenDevices(func(desc *gousb.DeviceDesc) bool {
		return IsAOADevice(uint16(desc.Vendor), uint16(desc.Product))
	})
	if err != nil {
		return nil, err
	}

	if len(devs) == 0 {
		return nil, &DetailError{Err: ErrDeviceNotFound, Detail: ": no AOA device found"}
	}

	// Use the first matching device, close extras.
	for i := 1; i < len(devs); i++ {
		if closeErr := devs[i].Close(); closeErr != nil {
			log.Warn("failed to close extra AOA device", "error", closeErr)
		}
	}

	return gousbDevice{devs[0]}, nil
}

// switchToAOA finds the first Android device and sends AOA control transfers
// to switch it into accessory mode.
func (c gousbContext) switchToAOA(log *slog.Logger) error {
	// Open all USB devices to find an Android phone.
	devs, err := c.OpenDevices(func(_ *gousb.DeviceDesc) bool {
		return true // Open all devices, filter below
	})
	if err != nil {
		return &USBError{Op: "enumerate devices", Err: err}
	}

	defer func() {
		for _, d := range devs {
			if closeErr := d.Close(); closeErr != nil {
				log.Warn("failed to close USB device", "error", closeErr)
			}
		}
	}()

	for _, dev := range devs {
		// Try to get AOA protocol version.
		buf := make([]byte, 2)
		n, err := dev.Control(
			gousb.ControlIn|gousb.ControlVendor|gousb.ControlDevice,
			AOARequestGetProtocol, 0, 0, buf,
		)
		if err != nil || n < 2 {
			continue // Not an AOA-capable device
		}

		version := binary.LittleEndian.Uint16(buf[:2])
		if version < 1 {
			continue
		}

		log.Debug("found AOA-capable device", "version", version)

		// Send accessory identification strings.
		strings := []struct {
			index uint16
			value string
		}{
			{AOAStringManufacturer, XKeyAOAManufacturer},
			{AOAStringModel, XKeyAOAModel},
			{AOAStringDescription, XKeyAOADescription},
			{AOAStringVersion, XKeyAOAVersion},
		}

		for _, s := range strings {
			data := append([]byte(s.value), 0) // null-terminated
			_, err := dev.Control(
				gousb.ControlOut|gousb.ControlVendor|gousb.ControlDevice,
				AOARequestSendString, 0, s.index, data,
			)
			if err != nil {
				return &USBError{Op: fmt.Sprintf("send AOA string %d", s.index), Err: err}
			}
		}

		// Start accessory mode.
		_, err = dev.Control(
			gousb.ControlOut|gousb.ControlVendor|gousb.ControlDevice,
			AOARequestStart, 0, 0, nil,
		)
		if err != nil {
			return &USBError{Op: "start AOA mode", Err: err}
		}

		log.Info("AOA switchover initiated")
		return nil
	}

	return ErrDeviceNotFound
}

// usbOperation is one Send or Receive in flight.
type usbOperation struct {
	// ctx ends with the caller's context, after the operation timeout or when
	// the transport closes, whichever is first.
	ctx   context.Context
	end   func()
	inEP  usbInEndpoint
	outEP usbOutEndpoint
}

// beginOperation starts a Send or Receive. Close waits until its end function
// has run before it releases the device.
func (t *USBTransport) beginOperation(parent context.Context) (*usbOperation, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.closed.Load() {
		return nil, ErrBackendClosed
	}
	t.ops.Add(1)

	ctx, cancel := context.WithCancelCause(parent)
	stop := context.AfterFunc(t.lifetime, func() { cancel(ErrBackendClosed) })
	ctx, cancelTimeout := context.WithTimeoutCause(ctx, t.cfg.OperationTimeout, ErrTimeout)

	return &usbOperation{
		ctx: ctx,
		end: func() {
			cancelTimeout()
			stop()
			cancel(nil)
			t.ops.Done()
		},
		inEP:  t.inEP,
		outEP: t.outEP,
	}, nil
}

// failOperation returns the error of an operation whose transfer failed with
// err. Part of a frame may have been transferred, so the frame boundary is
// lost: the transport is disconnected and refuses further operations.
func (t *USBTransport) failOperation(ctx context.Context, err error) error {
	t.connected.Store(false)

	if ctx.Err() == nil {
		return ErrConnectionFailed
	}
	cause := context.Cause(ctx)
	t.log.Debug("USB operation cut short", "cause", cause, "error", err)
	switch {
	case errors.Is(cause, ErrBackendClosed):
		return ErrBackendClosed
	case errors.Is(cause, ErrTimeout):
		return ErrTimeout
	default:
		return &SentinelCauseError{Sentinel: ErrConnectionFailed, Cause: ctx.Err()}
	}
}

// Send transmits a length-prefixed message to the connected phone.
//
// It returns ErrTimeout after the operation timeout, and an error matching
// ctx.Err() when ctx ends first. Either way the phone may hold part of the
// frame, so the transport is disconnected afterwards: every later operation
// returns ErrNotConnected. Close it and connect a new one.
func (t *USBTransport) Send(ctx context.Context, message []byte) error {
	if t.closed.Load() {
		return ErrBackendClosed
	}
	if !t.connected.Load() {
		return ErrNotConnected
	}
	if len(message) > MaxUSBMessageSize {
		return &MessageTooLargeError{Size: len(message), Limit: MaxUSBMessageSize}
	}

	op, err := t.beginOperation(ctx)
	if err != nil {
		return err
	}
	defer op.end()

	if op.outEP == nil {
		return ErrNotConnected
	}

	// Build the framed message: [2-byte big-endian length][payload]
	frame := make([]byte, usbFrameHeaderSize+len(message))
	binary.BigEndian.PutUint16(frame[:usbFrameHeaderSize], uint16(len(message)))
	copy(frame[usbFrameHeaderSize:], message)

	// Write in chunks matching bulk transfer size.
	for offset := 0; offset < len(frame); {
		end := offset + usbBulkTransferSize
		if end > len(frame) {
			end = len(frame)
		}
		n, err := op.outEP.WriteContext(op.ctx, frame[offset:end])
		if err != nil {
			t.log.Error("USB write error", "error", err)
			return t.failOperation(op.ctx, err)
		}
		offset += n
	}

	t.log.Debug("sent USB message", "size", len(message))
	return nil
}

// Receive reads a complete length-prefixed message from the phone.
//
// It returns ErrTimeout after the operation timeout, and an error matching
// ctx.Err() when ctx ends first. Either way part of a frame may have been
// read, and an answer that comes late would be taken for the next one, so the
// transport is disconnected afterwards: every later operation returns
// ErrNotConnected. Close it and connect a new one.
func (t *USBTransport) Receive(ctx context.Context) ([]byte, error) {
	if t.closed.Load() {
		return nil, ErrBackendClosed
	}
	if !t.connected.Load() {
		return nil, ErrNotConnected
	}

	op, err := t.beginOperation(ctx)
	if err != nil {
		return nil, err
	}
	defer op.end()

	if op.inEP == nil {
		return nil, ErrNotConnected
	}

	// Read the 2-byte length header.
	header := make([]byte, usbFrameHeaderSize)
	if err := t.readFull(op.ctx, op.inEP, header); err != nil {
		return nil, err
	}

	length := binary.BigEndian.Uint16(header)
	if length == 0 {
		return []byte{}, nil
	}

	// Read the payload.
	payload := make([]byte, length)
	if err := t.readFull(op.ctx, op.inEP, payload); err != nil {
		return nil, err
	}

	t.log.Debug("received USB message", "size", length)
	return payload, nil
}

// readFull reads exactly len(buf) bytes from the USB IN endpoint.
func (t *USBTransport) readFull(ctx context.Context, inEP usbInEndpoint, buf []byte) error {
	offset := 0
	for offset < len(buf) {
		n, err := inEP.ReadContext(ctx, buf[offset:])
		if err != nil {
			if errors.Is(err, io.EOF) {
				t.connected.Store(false)
				return ErrNotConnected
			}
			return t.failOperation(ctx, err)
		}
		offset += n
	}
	return nil
}

// SendAndReceive sends a message and waits for the response.
func (t *USBTransport) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	if err := t.Send(ctx, message); err != nil {
		return nil, err
	}
	return t.Receive(ctx)
}

// IsConnected returns true if the transport is currently connected.
func (t *USBTransport) IsConnected() bool {
	return t.connected.Load() && !t.closed.Load()
}

// Close closes the transport permanently and releases all resources.
// After Close, the transport cannot be reconnected. A Send or Receive in
// flight ends with ErrBackendClosed before the device is released.
func (t *USBTransport) Close() (err error) {
	if t.closed.Swap(true) {
		return nil
	}

	t.log.Debug("closing USB transport")
	t.endLifetime()

	t.mu.Lock()
	defer t.mu.Unlock()
	t.connected.Store(false)

	// libusb does not allow a device to close under a transfer.
	t.ops.Wait()

	if t.intf != nil {
		t.intf.Close()
		t.intf = nil
	}

	// The device does not close while its configuration is open, nor the
	// context while the device is.
	if t.config != nil {
		if closeErr := t.config.Close(); closeErr != nil {
			err = errors.Join(err, &USBError{Op: "close config", Err: closeErr})
		}
		t.config = nil
	}

	if t.device != nil {
		if closeErr := t.device.Close(); closeErr != nil {
			err = errors.Join(err, &USBError{Op: "close device", Err: closeErr})
		}
		t.device = nil
	}

	if t.usbCtx != nil {
		if closeErr := t.usbCtx.Close(); closeErr != nil {
			err = errors.Join(err, &USBError{Op: "close context", Err: closeErr})
		}
		t.usbCtx = nil
	}

	t.inEP = nil
	t.outEP = nil

	return err
}
