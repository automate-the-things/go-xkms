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
	"sync"
	"sync/atomic"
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

// cancelWait bounds what follows a timed-out command, all of it together:
// sending CTAPHID_CANCEL, waiting for the command's answer, and closing the
// device. A close with no such deadline ahead of it may take as long by itself.
const cancelWait = 500 * time.Millisecond

// errChannelInUse refuses a command while an earlier one that timed out still
// uses the device. It wraps ErrOperationTimeout: the caller could not be
// served because of that timeout.
var errChannelInUse = &errs.Wrapped{
	Msg: "the security key has not ended the previous request",
	Err: ErrOperationTimeout,
}

// errCancelFailed refuses a command after the cancel of an earlier one that
// timed out could not be written: the device does not take packets as it should.
var errCancelFailed = &errs.Wrapped{
	Msg: "the previous security key request timed out and could not be cancelled",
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

// errCloseStalled reports a device whose own Close has not returned in time,
// although no write to it is stalled.
var errCloseStalled = &errs.Wrapped{
	Msg: "the security key has not finished closing",
	Err: ErrOperationTimeout,
}

// errDeviceClosed refuses a command once Close has started, whether or not the
// device has finished closing.
var errDeviceClosed = &errs.Message{Msg: "the security key has been closed"}

// CTAPHIDDevice wraps a HID device with CTAP protocol handling. It carries one
// command at a time and is not safe for concurrent commands.
type CTAPHIDDevice struct {
	device HIDDevice
	cid    uint32
	config *Config

	// retired, when non-nil, refuses every later command. It is set when a
	// write outlasted its command, since what the key received is then unknown,
	// and when a cancel could not be written.
	retired error

	// late is the reader that the last command left behind when it timed out.
	// No other command starts until that reader has ended.
	late *reply

	// unanswered is true from the start of a command until its reader has
	// taken the final response. Until late has ended it belongs to that reader.
	unanswered bool

	// writing is non-nil after a write outlasted its command. It is closed
	// once the writer no longer uses device, the cancel it owes included.
	writing <-chan struct{}

	// closeBy is cancelWait after the last command's timeout: the one deadline
	// for its cancel, its late answer, and the close. It is zero after a command
	// that ended before its timeout.
	closeBy time.Time

	// mu makes the admission of a command and the start of the close exclude
	// each other, and settles who reports the error of a close. It guards
	// closing, closed, closeErr and closeGivenUp, and also closeBy and writing,
	// which the running command alone sets and a close reads. It is never held
	// across a call on device.
	mu sync.Mutex

	// closing refuses every later command. It is set when the one close of
	// device starts, whichever call asks first, and a cancel that a stalled
	// writer still owes the key goes out regardless.
	closing bool

	// closeErr is the result of that close, valid once closed is closed.
	closed   chan struct{}
	closeErr error

	// closeGivenUp is set, under mu, by a call that returns before the close
	// has ended. The goroutine that closes device then logs the error.
	closeGivenUp bool
}

// reply is what a reader took from the device. data and err are valid once
// ended is closed.
type reply struct {
	ended chan struct{}
	data  []byte
	err   error
}

// NewCTAPHIDDevice creates a new CTAP HID device. config must not be nil. It
// takes device over: on an error it closes device itself, and the caller must
// not. It returns at most cancelWait after config.Timeout even when a stalled
// write delays that close.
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
	deadline := time.Now().Add(timeout)
	if err := d.claimChannel(deadline.Add(cancelWait)); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	defer func() {
		if ctx.Err() == nil {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.closeBy = time.Time{} // no timeout, so no deadline follows from it
		}
	}()

	var cancelPacket []byte
	if cmd == CTAPHID_CBOR {
		cancelPacket = d.createPackets(cid, CTAPHID_CANCEL, nil)[0]
	}
	w := d.startWriter(ctx, d.createPackets(cid, cmd, data), cancelPacket)
	select {
	case err := <-w.result:
		if err != nil {
			return nil, err
		}
	case <-ctx.Done():
		skipped := w.takeLast()
		d.abandon(w)
		if cancelPacket == nil || skipped {
			return nil, ErrOperationTimeout
		}
		// The last packet went out or is about to: the key may hold the whole
		// command, and its answer may already be here. The writer sends the
		// cancel.
		d.late = d.startReader(cid, cmd)
		return d.lateAnswer()
	}

	resp, err := d.readResponse(ctx, cid, cmd)
	if d.late == nil || cancelPacket == nil {
		return resp, err
	}
	d.sendCancel(cancelPacket)
	return d.lateAnswer()
}

// refuseClosed returns the error for a command after the start of the close, and
// nil before it.
func (d *CTAPHIDDevice) refuseClosed() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing {
		return errDeviceClosed
	}
	return nil
}

// claimChannel starts a command, or refuses it once the close has started, and
// while the response of an earlier command is outstanding: nothing in a response
// tells which command it answers. closeBy is the deadline a close shares with
// the command.
func (d *CTAPHIDDevice) claimChannel(closeBy time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing {
		return errDeviceClosed
	}
	if d.retired != nil {
		return d.retired
	}
	if d.late != nil {
		select {
		case <-d.late.ended:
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
	d.late, d.unanswered = nil, true
	d.closeBy = closeBy
	return nil
}

// writer writes packets to the device in the background. Whoever starts one
// either receives from result or hands it to abandon.
type writer struct {
	result    chan error    // unbuffered: the outcome, while someone waits for it
	abandoned chan struct{} // closed when nobody does any more
	ended     chan struct{} // closed once the writer no longer uses the device
	last      atomic.Bool   // taken by takeLast
}

// takeLast settles, once, whether the last packet goes out. The writer takes it
// to write that packet, whatever happens after that. A caller that gives the
// command up takes it so that the packet never goes out. It returns false when
// the other one was first.
func (w *writer) takeLast() bool { return w.last.CompareAndSwap(false, true) }

// startWriter writes packets in order and starts none after ctx has ended. When
// the last packet still goes out after the writer was abandoned, the key holds
// the command in full: lateCancel, when non-nil, is then written to end it.
func (d *CTAPHIDDevice) startWriter(ctx context.Context, packets [][]byte, lateCancel []byte) *writer {
	w := &writer{
		result:    make(chan error),
		abandoned: make(chan struct{}),
		ended:     make(chan struct{}),
	}
	go func() {
		defer close(w.ended)
		err := d.writeAll(ctx, packets, w)
		select {
		case w.result <- err:
		case <-w.abandoned:
			if err == nil && lateCancel != nil {
				_, err = d.device.Write(lateCancel)
				logCancelFailure(err)
			}
		}
	}()
	return w
}

// abandon leaves the device to w, whose write has stalled, and retires the
// channel.
func (d *CTAPHIDDevice) abandon(w *writer) {
	close(w.abandoned)
	d.retired = errChannelInUse
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writing = w.ended
}

// writeAll writes packets in order for w and starts none after ctx has ended,
// except that a last packet it has taken goes out: the caller then waits for the
// answer. When the caller took it first, writeAll leaves it out.
func (d *CTAPHIDDevice) writeAll(ctx context.Context, packets [][]byte, w *writer) error {
	for i, packet := range packets {
		if ctx.Err() != nil {
			return ErrOperationTimeout
		}
		if i == len(packets)-1 && !w.takeLast() {
			return ErrOperationTimeout
		}
		if _, err := d.device.Write(packet); err != nil {
			return &errs.Wrapped{Msg: "failed to write HID packet", Err: err}
		}
	}
	return nil
}

// sendCancel sends cancelPacket for the command that timed out, and waits for
// the write until closeBy. A cancel that is not written retires the channel; it
// says nothing about the command's answer, which may still arrive.
func (d *CTAPHIDDevice) sendCancel(cancelPacket []byte) {
	bound := time.NewTimer(time.Until(d.closeBy))
	defer bound.Stop()

	w := d.startWriter(context.Background(), [][]byte{cancelPacket}, nil)
	select {
	case err := <-w.result:
		if err != nil {
			logCancelFailure(err)
			d.retired = errCancelFailed
		}
	case <-bound.C:
		logCancelFailure(ErrOperationTimeout)
		d.abandon(w)
	}
}

// lateAnswer waits until closeBy for the answer to a command that timed out,
// which d.late reads. CTAPHID_CANCEL has no answer of its own: the cancelled
// command answers CTAP2_ERR_KEEPALIVE_CANCEL, and lateAnswer then returns
// ErrOperationTimeout. A key that completed the command before the cancel
// reached it sends that answer instead, and lateAnswer returns it.
func (d *CTAPHIDDevice) lateAnswer() ([]byte, error) {
	bound := time.NewTimer(time.Until(d.closeBy))
	defer bound.Stop()

	select {
	case <-d.late.ended:
	case <-bound.C:
		select {
		case <-d.late.ended: // an answer that came with the deadline still counts
		default:
			return nil, ErrOperationTimeout
		}
	}
	answer := d.late.data
	if d.late.err != nil || len(answer) == 0 || answer[0] == StatusKeepaliveCancel {
		return nil, ErrOperationTimeout
	}
	return answer, nil
}

// logCancelFailure logs a CTAPHID_CANCEL that was not sent in time. The command
// it was meant for has already timed out.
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

// startReader reads the response to cmd in the background.
func (d *CTAPHIDDevice) startReader(expectedCID uint32, cmd byte) *reply {
	reader := &reply{ended: make(chan struct{})}
	go func() {
		defer close(reader.ended)
		reader.data, reader.err = d.readResponseSync(expectedCID, cmd)
	}()
	return reader
}

// readResponse reads the response to cmd until ctx ends. On a timeout its
// reader still waits for the key, and becomes d.late.
func (d *CTAPHIDDevice) readResponse(ctx context.Context, expectedCID uint32, cmd byte) ([]byte, error) {
	reader := d.startReader(expectedCID, cmd)

	select {
	case <-reader.ended:
		return reader.data, reader.err
	case <-ctx.Done():
		select {
		case <-reader.ended: // an answer that came with the deadline still counts
			return reader.data, reader.err
		default:
		}
		d.late = reader
		return nil, ErrOperationTimeout
	}
}

// readResponseSync synchronously reads the response to expectedCmd, the byte the
// request carried: CTAP 2.1 section 11.2.9.1 answers CTAPHID_INIT, CTAPHID_PING
// and CTAPHID_CBOR each with their own command byte, or with CTAPHID_ERROR. It
// clears d.unanswered only when it has read such a response to its end. After
// any other frame or error that response is outstanding.
func (d *CTAPHIDDevice) readResponseSync(expectedCID uint32, expectedCmd byte) ([]byte, error) {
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
		return d.readResponseSync(expectedCID, expectedCmd)
	}

	payloadLen := int(binary.BigEndian.Uint16(packet[5:7]))

	// Handle error responses: one byte, the error code
	if cmd == CTAPHID_ERROR {
		if payloadLen != 1 {
			return nil, &errs.Message{Msg: fmt.Sprintf("invalid CTAPHID_ERROR length: %d", payloadLen)}
		}
		d.unanswered = false
		return nil, &errs.Message{Msg: fmt.Sprintf("CTAPHID error: 0x%02X", packet[7])}
	}

	if cmd != expectedCmd {
		return nil, &errs.Message{Msg: fmt.Sprintf("unexpected response: expected command 0x%02X, got 0x%02X", expectedCmd, cmd)}
	}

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
	// sendCommand checks again: a close may start while the request is encoded.
	if err := d.refuseClosed(); err != nil {
		return nil, err
	}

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

// Close closes the device, once: a repeated Close waits for the same close and
// returns its result. When a write outlasted its command, the writer keeps the
// device until that write has returned and the cancel it may owe the key is
// out; the device is closed after that. Close waits until the device is closed,
// but at most until cancelWait after the command's timeout, then returns an
// error that wraps ErrOperationTimeout and leaves the rest to the background.
// When no command timed out, or that moment has passed and no write is stalled,
// Close waits at most cancelWait from its own start. Every command after the
// start of Close fails and sends nothing. An error of a close that ends in the
// background is logged.
func (d *CTAPHIDDevice) Close() error {
	return d.closeDevice(true)
}

// closeDevice starts the close of the device unless an earlier call has, and
// bounds the wait until the device's own Close has returned. With afterWriter
// the close starts only once the writer has ended, otherwise at once.
func (d *CTAPHIDDevice) closeDevice(afterWriter bool) error {
	bound := time.NewTimer(d.startClose(afterWriter))
	defer bound.Stop()
	select {
	case <-d.closed:
		return d.closeErr
	case <-bound.C:
	}
	return d.giveUpClose()
}

// giveUpClose ends the wait for the close at its bound. It returns the result of
// a close that has ended by then; otherwise it leaves the error to the
// goroutine that closes the device, and reports what the close waits for.
func (d *CTAPHIDDevice) giveUpClose() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.closed: // a close that ended with the deadline still counts
		return d.closeErr
	default:
	}
	d.closeGivenUp = true
	if d.writeStalled() {
		return errWriteStalled
	}
	return errCloseStalled
}

// startClose refuses every later command and starts the close of the device,
// unless an earlier call has, and returns how long the caller may wait for it.
func (d *CTAPHIDDevice) startClose(afterWriter bool) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closing {
		d.closing = true
		d.closed = make(chan struct{})
		writing := d.writing
		go func() {
			if afterWriter && writing != nil {
				<-writing
			}
			d.endClose(d.device.Close())
		}()
	}
	return d.closeWait()
}

// endClose records err as the result of the close, and logs it when a call has
// returned without it. Every other call returns it.
func (d *CTAPHIDDevice) endClose(err error) {
	d.mu.Lock()
	d.closeErr = err
	close(d.closed)
	givenUp := d.closeGivenUp
	d.mu.Unlock()
	if givenUp && err != nil {
		log.Printf("failed to close the security key in the background: %v", err)
	}
}

// closeWait returns how long a close may take from now: until closeBy, which it
// shares with the timed-out command. That deadline says nothing about a close
// when no command timed out, or once it has passed and the writer has ended: a
// key that closes at once would be reported as stalled. The close then gets
// cancelWait of its own. A write that is still stalled at closeBy gets no more.
// The caller holds mu.
func (d *CTAPHIDDevice) closeWait() time.Duration {
	wait := time.Until(d.closeBy)
	if wait <= 0 && !d.writeStalled() {
		return cancelWait
	}
	return wait
}

// writeStalled reports whether an abandoned writer still uses the device. The
// caller holds mu.
func (d *CTAPHIDDevice) writeStalled() bool {
	if d.writing == nil {
		return false
	}
	select {
	case <-d.writing:
		return false
	default:
		return true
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
