// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package pairingproto_test

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// These tests touch no USB device: they never call Connect.

func newTaggedUSBTransport(t *testing.T) *pairingproto.USBTransport {
	t.Helper()
	tr, err := pairingproto.NewUSBTransport(nil)
	if err != nil {
		t.Fatalf("NewUSBTransport(nil) error = %v", err)
	}
	if tr == nil {
		t.Fatal("NewUSBTransport(nil) = nil transport")
	}
	t.Cleanup(func() {
		if err := tr.Close(); err != nil {
			t.Errorf("Close() = %v", err)
		}
	})
	return tr
}

// TestNewUSBTransport_WithTag_StartsDisconnected pins that the real
// constructor succeeds and returns a disconnected transport.
func TestNewUSBTransport_WithTag_StartsDisconnected(t *testing.T) {
	tr := newTaggedUSBTransport(t)
	if tr.IsConnected() {
		t.Error("IsConnected() = true before Connect")
	}
}

// TestUSBTransport_WithTag_RefusesBeforeConnect pins that the real transport
// refuses I/O before Connect with ErrNotConnected, not ErrUSBUnavailable.
func TestUSBTransport_WithTag_RefusesBeforeConnect(t *testing.T) {
	tr := newTaggedUSBTransport(t)
	ctx := t.Context()

	check := func(op string, err error) {
		t.Helper()
		if !errors.Is(err, pairingproto.ErrNotConnected) {
			t.Errorf("%s() = %v, want ErrNotConnected", op, err)
		}
		if errors.Is(err, pairingproto.ErrUSBUnavailable) {
			t.Errorf("%s() = %v, matches ErrUSBUnavailable in a usb build", op, err)
		}
	}
	check("Send", tr.Send(ctx, []byte("x")))
	_, err := tr.Receive(ctx)
	check("Receive", err)
	_, err = tr.SendAndReceive(ctx, []byte("x"))
	check("SendAndReceive", err)
}

// TestUSBTransport_WithTag_RefusesAfterClose pins that the real transport
// refuses I/O after Close with ErrBackendClosed.
func TestUSBTransport_WithTag_RefusesAfterClose(t *testing.T) {
	tr := newTaggedUSBTransport(t)
	ctx := t.Context()
	if err := tr.Close(); err != nil {
		t.Fatalf("Close() = %v", err)
	}
	if err := tr.Send(ctx, []byte("x")); !errors.Is(err, pairingproto.ErrBackendClosed) {
		t.Errorf("Send() after Close = %v, want ErrBackendClosed", err)
	}
	if _, err := tr.Receive(ctx); !errors.Is(err, pairingproto.ErrBackendClosed) {
		t.Errorf("Receive() after Close = %v, want ErrBackendClosed", err)
	}
}
