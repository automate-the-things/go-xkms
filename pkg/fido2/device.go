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

package fido2

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/fxamacker/cbor/v2"
)

// HIDDevice interface for USB HID communication
// This allows for easy mocking in tests
type HIDDevice interface {
	Write([]byte) (int, error)
	Read([]byte) (int, error)
	Close() error
	Path() string
	ProductID() uint16
	VendorID() uint16
	Product() string
	Manufacturer() string
	SerialNumber() string
}

// HIDDeviceEnumerator interface for device enumeration
type HIDDeviceEnumerator interface {
	Enumerate(vendorID, productID uint16) ([]HIDDevice, error)
	Open(path string) (HIDDevice, error)
}

// CTAPHID protocol constants
const (
	// FIDO Alliance Vendor ID
	FIDOAllianceVID = 0xF1D0

	// HID Report descriptor usage page
	HIDUsagePage = 0xF1D0
	HIDUsage     = 0x01

	// CTAPHID Command codes
	CTAPHID_PING      = 0x81
	CTAPHID_MSG       = 0x83
	CTAPHID_LOCK      = 0x84
	CTAPHID_INIT      = 0x86
	CTAPHID_WINK      = 0x88
	CTAPHID_CBOR      = 0x90
	CTAPHID_CANCEL    = 0x91
	CTAPHID_KEEPALIVE = 0xBB
	CTAPHID_ERROR     = 0xBF

	// CTAPHID constants
	HIDPacketSize = 64
	InitNonceSize = 8
	CIDSize       = 4
	CIDBroadcast  = 0xFFFFFFFF
)

// cancelWait bounds what follows a timed-out command: sending CTAPHID_CANCEL,
// waiting for the cancelled command's answer, and closing the device while a
// write is stalled.
const cancelWait = 500 * time.Millisecond

// errChannelInUse refuses a command while an earlier one that timed out still
// uses the device. It wraps ErrOperationTimeout: the caller could not be
// served because of that timeout.
var errChannelInUse = &errs.Wrapped{
	Msg: "the security key has not ended the previous request",
	Err: ErrOperationTimeout,
}

// errChannelOutOfStep refuses a command after an earlier one failed before its
// final response was read. That response may still arrive, and the refused
// command would take it for its own.
var errChannelOutOfStep = &errs.Message{
	Msg: "the answer to the previous security key request was not read to its end",
}

// errWriteStalled reports a device that is not closed yet because a write to
// it has not returned.
var errWriteStalled = &errs.Wrapped{
	Msg: "the security key is closed only once the stalled write to it has ended",
	Err: ErrOperationTimeout,
}

// CTAPHIDDevice wraps a HID device with CTAP protocol handling. It carries one
// command at a time and is not safe for concurrent commands.
type CTAPHIDDevice struct {
	device HIDDevice
	cid    uint32
	config *Config

	// inUse is non-nil after a command timed out. It is closed once the
	// goroutine that command left behind no longer uses device, and never
	// closed when a write stalled: what the key received is then unknown.
	inUse <-chan struct{}

	// unanswered is true from the start of a command until its reader has
	// taken the final response. While inUse is open it belongs to that reader.
	unanswered bool

	// late is the reader of the last command, when that command timed out
	// waiting for the response.
	late *reply

	// writing is non-nil after a write outlasted its command. It is closed
	// once the writer no longer uses device, the cancel it owes included.
	writing <-chan struct{}

	// closeBy is when Close stops waiting for writing.
	closeBy time.Time
}

// reply is what a reader took from the device. data and err are valid once
// ended is closed.
type reply struct {
	ended chan struct{}
	data  []byte
	err   error
}

// NewCTAPHIDDevice creates a new CTAP HID device. config must not be nil. On an
// error it closes device, and returns at most cancelWait after config.Timeout
// even when a stalled write delays the close.
func NewCTAPHIDDevice(device HIDDevice, config *Config) (*CTAPHIDDevice, error) {
	ctapDev := &CTAPHIDDevice{
		device: device,
		config: config,
	}

	// Initialize the channel
	if err := ctapDev.init(); err != nil {
		// Channel setup owes the key no cancel, so nothing waits for the handle.
		if closeErr := ctapDev.closeDevice(false); closeErr != nil {
			log.Printf("failed to close device after init error: %v", closeErr)
		}
		return nil, &errs.Wrapped{Msg: "failed to initialize CTAP channel", Err: err}
	}

	return ctapDev, nil
}

// init performs CTAPHID_INIT to get a channel ID
func (d *CTAPHIDDevice) init() error {
	nonce := make([]byte, InitNonceSize)
	// Use a simple timestamp-based nonce for initialization
	binary.BigEndian.PutUint64(nonce, uint64(time.Now().UnixNano()))

	resp, err := d.sendCommand(CIDBroadcast, CTAPHID_INIT, nonce, d.config.Timeout)
	if err != nil {
		return &errs.Wrapped{Msg: "CTAPHID_INIT failed", Err: err}
	}

	if len(resp) < 17 {
		return &errs.Message{Msg: fmt.Sprintf("invalid CTAPHID_INIT response length: %d", len(resp))}
	}

	// Verify nonce echo
	if !bytes.Equal(resp[:8], nonce) {
		return &errs.Message{Msg: "nonce mismatch in CTAPHID_INIT response"}
	}

	// Extract channel ID
	d.cid = binary.BigEndian.Uint32(resp[8:12])

	return nil
}

// sendCommand sends a CTAPHID command and waits for its response. timeout
// covers both the writes and the wait. A command that times out returns
// ErrOperationTimeout, at most cancelWait after the timeout. When the key
// completed the command before it processed the cancel, sendCommand returns
// that answer instead.
//
// A timed-out CTAPHID_CBOR command is cancelled on the key, whatever CTAP
// command it carries, so that a later touch does not complete a request the
// caller has given up. No other command is: CTAP 2.1 section 11.2.9.1.5
// defines CTAPHID_CANCEL for the processing of a CTAPHID_CBOR request only,
// and CTAPHID_INIT has no channel of its own to cancel on.
func (d *CTAPHIDDevice) sendCommand(cid uint32, cmd byte, data []byte, timeout time.Duration) ([]byte, error) {
	if err := d.claimChannel(); err != nil {
		return nil, err
	}
	d.closeBy = time.Now().Add(timeout).Add(cancelWait)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var cancelPacket []byte
	if cmd == CTAPHID_CBOR {
		cancelPacket = d.createPackets(cid, CTAPHID_CANCEL, nil)[0]
	}
	if err := d.writePackets(ctx, d.createPackets(cid, cmd, data), cancelPacket); err != nil {
		return nil, err
	}

	resp, err := d.readResponse(ctx, cid)
	if d.late != nil && cancelPacket != nil {
		if answer, completed := d.cancelCommand(cancelPacket); completed {
			return answer, nil
		}
	}
	return resp, err
}

// claimChannel starts a command, or refuses it while the response of an earlier
// one is outstanding: nothing in a response tells which command it answers.
func (d *CTAPHIDDevice) claimChannel() error {
	if d.inUse != nil {
		select {
		case <-d.inUse:
		default:
			return errChannelInUse
		}
		if d.unanswered {
			return errChannelInUse
		}
	}
	if d.unanswered {
		return errChannelOutOfStep
	}
	d.inUse, d.late, d.unanswered = nil, nil, true
	return nil
}

// writePackets writes packets in order until ctx ends. When a write outlasts
// ctx, it returns ErrOperationTimeout and gives the device up: no packet
// follows the stalled one. The exception is a command whose last packet still
// goes out after that, which the key therefore holds in full: lateCancel, when
// non-nil, is then written to end it. d.writing reports when all that is over.
func (d *CTAPHIDDevice) writePackets(ctx context.Context, packets [][]byte, lateCancel []byte) error {
	written := make(chan error)
	abandoned := make(chan struct{})
	ended := make(chan struct{})

	go func() {
		defer close(ended)
		err := d.writeAll(ctx, packets)
		select {
		case written <- err:
		case <-abandoned:
			if err == nil && lateCancel != nil {
				logCancelFailure(d.writeAll(context.WithoutCancel(ctx), [][]byte{lateCancel}))
			}
		}
	}()

	select {
	case err := <-written:
		return err
	case <-ctx.Done():
		close(abandoned)
		d.inUse = make(chan struct{})
		d.writing = ended
		return ErrOperationTimeout
	}
}

// writeAll writes packets in order and starts none after ctx has ended.
func (d *CTAPHIDDevice) writeAll(ctx context.Context, packets [][]byte) error {
	for _, packet := range packets {
		if ctx.Err() != nil {
			return ErrOperationTimeout
		}
		if _, err := d.device.Write(packet); err != nil {
			return &errs.Wrapped{Msg: "failed to write HID packet", Err: err}
		}
	}
	return nil
}

// cancelCommand sends cancelPacket for the command that timed out, then waits
// for the key to answer that command. CTAPHID_CANCEL has no answer of its own;
// the cancelled command answers CTAP2_ERR_KEEPALIVE_CANCEL, which the reader
// the command left behind consumes. cancelWait bounds both steps.
//
// A key that completed the command before the cancel reached it sends that
// answer instead: cancelCommand then returns it and true.
func (d *CTAPHIDDevice) cancelCommand(cancelPacket []byte) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), cancelWait)
	defer cancel()

	if err := d.writePackets(ctx, [][]byte{cancelPacket}, nil); err != nil {
		logCancelFailure(err)
		cancel() // take an answer that is already here, wait for none
	}
	select {
	case <-d.late.ended:
	case <-ctx.Done():
		select {
		case <-d.late.ended:
		default:
			return nil, false
		}
	}
	answer := d.late.data
	completed := d.late.err == nil && len(answer) > 0 && answer[0] != StatusKeepaliveCancel
	return answer, completed
}

// logCancelFailure logs a CTAPHID_CANCEL that was not sent. The command it was
// meant for has already failed with ErrOperationTimeout.
func logCancelFailure(err error) {
	if err != nil {
		log.Printf("failed to cancel the timed-out security key request: %v", err)
	}
}

// createPackets creates CTAPHID packets from payload
func (d *CTAPHIDDevice) createPackets(cid uint32, cmd byte, data []byte) [][]byte {
	var packets [][]byte
	dataLen := len(data)

	// First packet (initialization packet)
	firstPacket := make([]byte, HIDPacketSize)
	binary.BigEndian.PutUint32(firstPacket[0:4], cid)
	firstPacket[4] = cmd
	binary.BigEndian.PutUint16(firstPacket[5:7], uint16(dataLen))

	// First packet payload size: 64 - 7 = 57 bytes
	firstPayloadSize := HIDPacketSize - 7
	if dataLen <= firstPayloadSize {
		copy(firstPacket[7:], data)
		return [][]byte{firstPacket}
	}

	copy(firstPacket[7:], data[:firstPayloadSize])
	packets = append(packets, firstPacket)
	data = data[firstPayloadSize:]

	// Continuation packets
	seq := byte(0)
	for len(data) > 0 {
		packet := make([]byte, HIDPacketSize)
		binary.BigEndian.PutUint32(packet[0:4], cid)
		packet[4] = seq

		// Continuation packet payload size: 64 - 5 = 59 bytes
		contPayloadSize := HIDPacketSize - 5
		n := contPayloadSize
		if len(data) < n {
			n = len(data)
		}
		copy(packet[5:], data[:n])

		packets = append(packets, packet)
		data = data[n:]
		seq++
	}

	return packets
}

// readResponse reads CTAPHID response packets until ctx ends. On a timeout its
// reader still waits for the key: d.late is that reader, and d.inUse reports
// when it has ended.
func (d *CTAPHIDDevice) readResponse(ctx context.Context, expectedCID uint32) ([]byte, error) {
	reader := &reply{ended: make(chan struct{})}
	go func() {
		defer close(reader.ended)
		reader.data, reader.err = d.readResponseSync(expectedCID)
	}()

	select {
	case <-reader.ended:
		return reader.data, reader.err
	case <-ctx.Done():
		select {
		case <-reader.ended: // an answer that came with the deadline still counts
			return reader.data, reader.err
		default:
		}
		d.late, d.inUse = reader, reader.ended
		return nil, ErrOperationTimeout
	}
}

// readResponseSync synchronously reads response packets. It clears d.unanswered
// only when it has read the final response of the channel to its end, which a
// CTAPHID_ERROR is too. After any other error that response is outstanding.
func (d *CTAPHIDDevice) readResponseSync(expectedCID uint32) ([]byte, error) {
	// Read first packet
	packet := make([]byte, HIDPacketSize)
	n, err := d.device.Read(packet)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to read first packet", Err: err}
	}
	if n != HIDPacketSize {
		return nil, &errs.Message{Msg: fmt.Sprintf("incomplete first packet: got %d bytes", n)}
	}

	// Parse first packet
	cid := binary.BigEndian.Uint32(packet[0:4])
	if cid != expectedCID {
		return nil, &errs.Message{Msg: fmt.Sprintf("channel ID mismatch: expected 0x%08X, got 0x%08X", expectedCID, cid)}
	}

	cmd := packet[4]

	// Handle keepalive messages
	if cmd == CTAPHID_KEEPALIVE {
		// Status byte in packet[7]
		// Continue waiting for actual response
		return d.readResponseSync(expectedCID)
	}

	// Handle error responses
	if cmd == CTAPHID_ERROR {
		d.unanswered = false
		if n >= 8 {
			errCode := packet[7]
			return nil, &errs.Message{Msg: fmt.Sprintf("CTAPHID error: 0x%02X", errCode)}
		}
		return nil, ErrDeviceError
	}

	// Get payload length
	payloadLen := int(binary.BigEndian.Uint16(packet[5:7]))
	if payloadLen == 0 {
		d.unanswered = false
		return []byte{}, nil
	}

	// Read first packet payload
	firstPayloadSize := HIDPacketSize - 7
	var response []byte
	if payloadLen <= firstPayloadSize {
		response = make([]byte, payloadLen)
		copy(response, packet[7:7+payloadLen])
		d.unanswered = false
		return response, nil
	}

	response = make([]byte, payloadLen)
	copy(response, packet[7:])
	bytesRead := firstPayloadSize

	// Read continuation packets
	seq := byte(0)
	for bytesRead < payloadLen {
		packet := make([]byte, HIDPacketSize)
		n, err := d.device.Read(packet)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "failed to read continuation packet", Err: err}
		}
		if n != HIDPacketSize {
			return nil, &errs.Message{Msg: fmt.Sprintf("incomplete continuation packet: got %d bytes", n)}
		}

		// Verify CID and sequence
		packetCID := binary.BigEndian.Uint32(packet[0:4])
		if packetCID != expectedCID {
			return nil, &errs.Message{Msg: "channel ID mismatch in continuation"}
		}

		packetSeq := packet[4]
		if packetSeq != seq {
			return nil, &errs.Message{Msg: fmt.Sprintf("sequence mismatch: expected %d, got %d", seq, packetSeq)}
		}

		// Copy payload
		contPayloadSize := HIDPacketSize - 5
		remaining := payloadLen - bytesRead
		n = contPayloadSize
		if remaining < n {
			n = remaining
		}
		copy(response[bytesRead:], packet[5:5+n])
		bytesRead += n
		seq++
	}

	d.unanswered = false
	return response, nil
}

// SendCBOR sends a CTAP2 CBOR command
func (d *CTAPHIDDevice) SendCBOR(cmd byte, request interface{}) ([]byte, error) {
	var payload []byte

	// First byte is the CTAP command
	payload = append(payload, cmd)

	// Encode request as CBOR if provided
	if request != nil {
		enc, err := cbor.Marshal(request)
		if err != nil {
			return nil, &errs.Wrapped{Msg: "failed to encode CBOR request", Err: err}
		}
		payload = append(payload, enc...)
	}

	// Send CTAPHID_CBOR command
	resp, err := d.sendCommand(d.cid, CTAPHID_CBOR, payload, d.config.Timeout)
	if err != nil {
		return nil, err
	}

	if len(resp) == 0 {
		return nil, &errs.Message{Msg: "empty CBOR response"}
	}

	// First byte is status code
	status := resp[0]
	if status != StatusOK {
		return nil, d.handleCTAPError(status)
	}

	// Return CBOR payload (everything after status byte)
	if len(resp) == 1 {
		return []byte{}, nil
	}

	return resp[1:], nil
}

// ctapStatusErrors maps every CTAP2 status code defined in types.go to the
// error this package surfaces for it. A status that is absent here falls
// through to the hex rendering in handleCTAPError, which is reserved for codes
// the specification does not define.
//
// Four constants in types.go are deliberately absent:
//
//   - StatusOK, which never reaches handleCTAPError: sendCBOR only calls it
//     once it has established that the status is not StatusOK.
//   - StatusSpecLast, StatusExtensionFirst, StatusExtensionLast,
//     StatusVendorFirst and StatusVendorLast, which are range boundaries
//     rather than statuses. Codes inside the extension and vendor ranges are
//     authenticator-defined, so the hex rendering is the only honest answer
//     and the fallthrough is the intended behaviour for them.
//
// Statuses that already carry a named sentinel keep it, so errors.Is matching
// in the ceremony paths is unchanged.
var ctapStatusErrors = map[byte]error{
	StatusInvalidCommand:       &errs.Message{Msg: "invalid CTAP command"},
	StatusInvalidParameter:     &errs.Message{Msg: "invalid parameter"},
	StatusInvalidLength:        &errs.Message{Msg: "invalid length"},
	StatusInvalidSeq:           &errs.Message{Msg: "invalid sequence"},
	StatusTimeout:              ErrOperationTimeout,
	StatusChannelBusy:          &errs.Message{Msg: "channel busy"},
	StatusLockRequired:         &errs.Message{Msg: "command requires a channel lock"},
	StatusInvalidChannel:       &errs.Message{Msg: "invalid channel"},
	StatusCBORUnexpectedType:   &errs.Message{Msg: "CBOR element of unexpected type"},
	StatusInvalidCBOR:          ErrInvalidCBOR,
	StatusMissingParameter:     &errs.Message{Msg: "missing required parameter"},
	StatusLimitExceeded:        &errs.Message{Msg: "limit on the number of items exceeded"},
	StatusUnsupportedExtension: ErrUnsupportedExtension,
	StatusCredentialExcluded:   &errs.Message{Msg: "credential excluded"},
	StatusProcessing:           &errs.Message{Msg: "authenticator is still processing the request"},
	StatusInvalidCredential:    &errs.Message{Msg: "credential not valid for this authenticator"},
	StatusUserActionPending:    ErrUserPresenceRequired,
	StatusOperationPending:     &errs.Message{Msg: "an operation is already pending"},
	StatusNoOperations:         &errs.Message{Msg: "no request is pending"},
	StatusUnsupportedAlgorithm: &errs.Message{Msg: "unsupported algorithm"},
	StatusOperationDenied:      &errs.Message{Msg: "operation denied"},
	StatusKeyStoreFull:         &errs.Message{Msg: "credential storage is full"},
	StatusNotBusy:              &errs.Message{Msg: "authenticator is not busy"},
	StatusNoOperationPending:   &errs.Message{Msg: "no operation is pending"},
	StatusUnsupportedOption:    &errs.Message{Msg: "the authenticator does not support an option in the request"},
	StatusInvalidOption:        ErrInvalidOption,
	StatusKeepaliveCancel:      &errs.Message{Msg: "operation cancelled"},
	StatusNoCredentials:        ErrCredentialNotFound,
	StatusUserActionTimeout:    ErrOperationTimeout,
	StatusNotAllowed:           &errs.Message{Msg: "operation not allowed"},
	StatusPINInvalid:           ErrInvalidPIN,
	StatusPINBlocked:           ErrPINBlocked,
	StatusPINAuthInvalid:       ErrPINAuthInvalid,
	StatusPINAuthBlocked:       ErrPINAuthBlocked,
	StatusPINNotSet:            ErrPINNotSet,
	StatusPINRequired:          ErrPINRequired,
	StatusPINPolicyViolation:   &errs.Message{Msg: "the PIN does not satisfy the authenticator's policy"},
	StatusPINTokenExpired:      &errs.Message{Msg: "the pinUvAuthToken has expired"},
	StatusRequestTooLarge:      &errs.Message{Msg: "request too large for the authenticator"},
	StatusActionTimeout:        ErrOperationTimeout,
	StatusUPRequired:           ErrUserPresenceRequired,
	StatusUVBlocked:            &errs.Message{Msg: "user verification blocked"},
	StatusIntegrityFailure:     &errs.Message{Msg: "integrity check failed"},
	StatusInvalidSubcommand:    &errs.Message{Msg: "invalid subcommand"},
	StatusUVInvalid:            &errs.Message{Msg: "user verification failed"},
	StatusUnauthorizedPermission: &errs.Message{
		Msg: "the pinUvAuthToken lacks the permission this command requires"},
	StatusOtherError: &errs.Message{Msg: "the authenticator reported an unspecified error"},
}

// handleCTAPError converts a CTAP2 status code to the error this package
// surfaces for it. Codes the specification does not define — the extension and
// vendor ranges especially — render as hex, because no name exists to give
// them.
func (d *CTAPHIDDevice) handleCTAPError(status byte) error {
	if err, ok := ctapStatusErrors[status]; ok {
		return err
	}
	return &errs.Message{Msg: fmt.Sprintf("CTAP error: 0x%02X", status)}
}

// Ping sends a CTAPHID_PING command
func (d *CTAPHIDDevice) Ping(data []byte) ([]byte, error) {
	return d.sendCommand(d.cid, CTAPHID_PING, data, d.config.Timeout)
}

// Close closes the device. When a write outlasted its command, the writer keeps
// the device until that write has returned and the cancel it may owe the key is
// out; the device is closed after that. Close waits for this at most until
// cancelWait after the command's timeout, then returns an error that wraps
// ErrOperationTimeout and leaves the rest to the background.
func (d *CTAPHIDDevice) Close() error {
	return d.closeDevice(true)
}

// closeDevice closes the device and bounds the wait for a stalled write, which
// the device's own Close may wait for. With afterWriter the close starts only
// once the writer has ended, otherwise at once.
func (d *CTAPHIDDevice) closeDevice(afterWriter bool) error {
	if d.writing == nil {
		return d.device.Close()
	}
	select {
	case <-d.writing:
		return d.device.Close()
	default:
	}

	closed := make(chan error)
	abandoned := make(chan struct{})
	go func() {
		if afterWriter {
			<-d.writing
		}
		err := d.device.Close()
		select {
		case closed <- err:
		case <-abandoned:
			if err != nil {
				log.Printf("failed to close the security key after a stalled write: %v", err)
			}
		}
	}()

	timer := time.NewTimer(time.Until(d.closeBy))
	defer timer.Stop()
	select {
	case err := <-closed:
		return err
	case <-timer.C:
		close(abandoned)
		return errWriteStalled
	}
}

// Info returns device information
func (d *CTAPHIDDevice) Info() Device {
	return Device{
		Path:         d.device.Path(),
		VendorID:     d.device.VendorID(),
		ProductID:    d.device.ProductID(),
		Manufacturer: d.device.Manufacturer(),
		Product:      d.device.Product(),
		SerialNumber: d.device.SerialNumber(),
		Transport:    "usb",
	}
}
