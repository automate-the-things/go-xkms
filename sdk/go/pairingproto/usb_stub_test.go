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

//go:build !usb

package pairingproto_test

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// TestNewUSBTransport_WithoutTag_ReturnsErrUSBUnavailable pins that a build
// without the tag usb constructs no transport.
func TestNewUSBTransport_WithoutTag_ReturnsErrUSBUnavailable(t *testing.T) {
	cfgs := map[string]*pairingproto.USBTransportConfig{
		"nil config":     nil,
		"default config": pairingproto.DefaultUSBTransportConfig(),
	}
	for name, cfg := range cfgs {
		t.Run(name, func(t *testing.T) {
			tr, err := pairingproto.NewUSBTransport(cfg)
			if tr != nil {
				t.Errorf("NewUSBTransport() transport = %v, want nil", tr)
			}
			if !errors.Is(err, pairingproto.ErrUSBUnavailable) {
				t.Errorf("NewUSBTransport() error = %v, want ErrUSBUnavailable", err)
			}
		})
	}
}

// TestUSBTransport_WithoutTag_EveryOperationRefuses pins that no operation of
// the stub transport succeeds.
func TestUSBTransport_WithoutTag_EveryOperationRefuses(t *testing.T) {
	tr := &pairingproto.USBTransport{}
	ctx := t.Context()

	if err := tr.Connect(ctx); !errors.Is(err, pairingproto.ErrUSBUnavailable) {
		t.Errorf("Connect() = %v, want ErrUSBUnavailable", err)
	}
	if err := tr.Send(ctx, []byte("x")); !errors.Is(err, pairingproto.ErrUSBUnavailable) {
		t.Errorf("Send() = %v, want ErrUSBUnavailable", err)
	}
	data, err := tr.Receive(ctx)
	if !errors.Is(err, pairingproto.ErrUSBUnavailable) {
		t.Errorf("Receive() error = %v, want ErrUSBUnavailable", err)
	}
	if data != nil {
		t.Errorf("Receive() data = %x, want nil", data)
	}
	data, err = tr.SendAndReceive(ctx, []byte("x"))
	if !errors.Is(err, pairingproto.ErrUSBUnavailable) {
		t.Errorf("SendAndReceive() error = %v, want ErrUSBUnavailable", err)
	}
	if data != nil {
		t.Errorf("SendAndReceive() data = %x, want nil", data)
	}
	if tr.IsConnected() {
		t.Error("IsConnected() = true, want false")
	}
	if err := tr.Close(); err != nil {
		t.Errorf("Close() = %v, want nil", err)
	}
}
