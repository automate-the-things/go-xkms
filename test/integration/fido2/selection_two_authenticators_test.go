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

//go:build integration && fido2

package fido2

import (
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/pkg/fido2/virtualdevice"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/require"
)

// touchPresence is a user presence handler that answers only when the test
// touches it. A cancelled request records that its prompt was closed.
type touchPresence struct {
	started chan struct{}
	touch   chan struct{}
	closed  chan struct{}
}

func newTouchPresence() *touchPresence {
	return &touchPresence{
		started: make(chan struct{}, 1),
		touch:   make(chan struct{}),
		closed:  make(chan struct{}, 1),
	}
}

func (p *touchPresence) RequestUserPresence(ctx context.Context, _ *authenticator.UserPresenceRequest) (*authenticator.UserPresenceResult, error) {
	select {
	case p.started <- struct{}{}:
	default:
	}
	select {
	case <-p.touch:
		return &authenticator.UserPresenceResult{Approved: true}, nil
	case <-ctx.Done():
		select {
		case p.closed <- struct{}{}:
		default:
		}
		return nil, ctx.Err()
	}
}

func (p *touchPresence) RequestUserVerification(context.Context, *authenticator.UserVerificationRequest) (*authenticator.UserVerificationResult, error) {
	return nil, authenticator.ErrUserVerificationDenied
}

// selectionHost is one virtual authenticator as a platform sees it: a HID
// device, its channel, and everything it has answered on that channel.
type selectionHost struct {
	device    *virtualdevice.NativeVirtualDevice
	presence  *touchPresence
	cid       uint32
	mu        sync.Mutex
	keepalive []byte
	answer    chan byte
}

func newSelectionHost(t *testing.T, serial string) *selectionHost {
	t.Helper()
	presence := newTouchPresence()
	device, err := virtualdevice.NewNativeVirtualDevice(&virtualdevice.NativeVirtualDeviceConfig{
		SerialNumber:        serial,
		Manufacturer:        "go-xkms",
		Product:             "xKey Selection Test",
		EnablePIN:           true,
		RequireUserPresence: true,
		UserPresenceHandler: presence,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = device.Close() })

	h := &selectionHost{device: device, presence: presence, answer: make(chan byte, 1)}
	h.cid = h.init(t)
	go h.readLoop()
	return h
}

func (h *selectionHost) init(t *testing.T) uint32 {
	t.Helper()
	packet := make([]byte, xkms.FIDO2HIDPacketSize)
	binary.BigEndian.PutUint32(packet[0:4], xkms.FIDO2CIDBroadcast)
	packet[4] = xkms.FIDO2CTAPHIDInit
	binary.BigEndian.PutUint16(packet[5:7], 8)
	copy(packet[7:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	_, err := h.device.Write(packet)
	require.NoError(t, err)
	resp := make([]byte, xkms.FIDO2HIDPacketSize)
	_, err = h.device.Read(resp)
	require.NoError(t, err)
	require.Equal(t, byte(xkms.FIDO2CTAPHIDInit), resp[4])
	return binary.BigEndian.Uint32(resp[15:19])
}

// readLoop records keepalives and delivers the first CBOR or ERROR answer on
// the host's channel. It ends when the device is closed.
func (h *selectionHost) readLoop() {
	for {
		resp := make([]byte, xkms.FIDO2HIDPacketSize)
		if _, err := h.device.Read(resp); err != nil {
			return
		}
		if binary.BigEndian.Uint32(resp[0:4]) != h.cid {
			continue
		}
		switch resp[4] {
		case xkms.FIDO2CTAPHIDKeepalive:
			h.mu.Lock()
			h.keepalive = append(h.keepalive, resp[7])
			h.mu.Unlock()
		case xkms.FIDO2CTAPHIDCBOR, xkms.FIDO2CTAPHIDError:
			select {
			case h.answer <- resp[7]:
			default:
			}
		}
	}
}

func (h *selectionHost) keepalives() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]byte(nil), h.keepalive...)
}

func (h *selectionHost) send(t *testing.T, cmd byte, payload ...byte) {
	t.Helper()
	packet := make([]byte, xkms.FIDO2HIDPacketSize)
	binary.BigEndian.PutUint32(packet[0:4], h.cid)
	packet[4] = cmd
	binary.BigEndian.PutUint16(packet[5:7], uint16(len(payload)))
	copy(packet[7:], payload)
	_, err := h.device.Write(packet)
	require.NoError(t, err)
}

func (h *selectionHost) awaitPrompt(t *testing.T) {
	t.Helper()
	select {
	case <-h.presence.started:
	case <-time.After(5 * time.Second):
		t.Fatal("Selection never asked for user presence")
	}
}

// TestSelection_TwoVirtualAuthenticatorsOneHost drives authenticatorSelection
// the way a browser does with two authenticators connected: it sends Selection
// to both, the user touches one, and the platform cancels the other. The
// untouched authenticator gives no answer, only UP_NEEDED keepalives, until
// the CANCEL ends its wait with CTAP2_ERR_KEEPALIVE_CANCEL and closes its
// prompt (#2345).
func TestSelection_TwoVirtualAuthenticatorsOneHost(t *testing.T) {
	touched := newSelectionHost(t, "SEL-TOUCHED")
	untouched := newSelectionHost(t, "SEL-UNTOUCHED")

	touched.send(t, xkms.FIDO2CTAPHIDCBOR, authenticator.CmdSelection)
	untouched.send(t, xkms.FIDO2CTAPHIDCBOR, authenticator.CmdSelection)
	touched.awaitPrompt(t)
	untouched.awaitPrompt(t)

	// Neither answers before a touch.
	select {
	case s := <-touched.answer:
		t.Fatalf("touched authenticator answered 0x%02X before the touch", s)
	case s := <-untouched.answer:
		t.Fatalf("untouched authenticator answered 0x%02X before any touch", s)
	case <-time.After(300 * time.Millisecond):
	}

	close(touched.presence.touch)
	select {
	case s := <-touched.answer:
		require.Equal(t, byte(authenticator.StatusOK), s, "touched authenticator status")
	case <-time.After(5 * time.Second):
		t.Fatal("touched authenticator never answered Selection")
	}

	// The untouched one still waits, sending UP_NEEDED keepalives only.
	deadline := time.Now().Add(5 * time.Second)
	for len(untouched.keepalives()) == 0 && time.Now().Before(deadline) {
		select {
		case s := <-untouched.answer:
			t.Fatalf("untouched authenticator answered Selection with 0x%02X", s)
		case <-time.After(20 * time.Millisecond):
		}
	}
	kas := untouched.keepalives()
	require.NotEmpty(t, kas, "untouched authenticator sent no keepalive while it waited")
	for _, ka := range kas {
		require.Equal(t, byte(authenticator.KeepaliveStatusUpNeeded), ka)
	}
	select {
	case s := <-untouched.answer:
		t.Fatalf("untouched authenticator answered Selection with 0x%02X", s)
	default:
	}

	// The platform cancels the authenticator the user did not choose.
	untouched.send(t, authenticator.CTAPHIDCancel)
	select {
	case s := <-untouched.answer:
		require.Equal(t, byte(authenticator.StatusKeepaliveCancel), s, "cancelled Selection status")
	case <-time.After(5 * time.Second):
		t.Fatal("CANCEL did not end the untouched authenticator's Selection")
	}
	select {
	case <-untouched.presence.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("CANCEL did not close the untouched authenticator's prompt")
	}
}
