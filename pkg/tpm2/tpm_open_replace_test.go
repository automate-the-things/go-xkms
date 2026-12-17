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

//go:build !windows

package tpm2

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// TestOpen_ReplacesTheDeviceWithTheTransport: a TPM reopened on a Unix
// socket keeps nothing of the device transport it replaces, so nothing
// classifies the socket's commands by the old device, and the device file
// is closed (#3216).
func TestOpen_ReplacesTheDeviceWithTheTransport(t *testing.T) {
	dir, err := os.MkdirTemp("", "tpmsock")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "tpm.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()

	device, err := os.CreateTemp(dir, "tpmrm0")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	tpm := &TPM2{
		config: &Config{Device: sock},
		logger: slog.Default(),
		device: device,
	}
	if err := tpm.Open(); err != nil {
		t.Fatalf("Open on %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = tpm.conn.Close() })

	if tpm.device != nil {
		t.Fatal("Open on a socket kept the replaced device")
	}
	if tpm.conn == nil || tpm.transport == nil {
		t.Fatal("Open on a socket did not record the socket transport")
	}
	if _, err := device.Write([]byte{0}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write to the replaced device = %v, want os.ErrClosed", err)
	}
}
