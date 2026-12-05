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

//go:build integration && fido2 && linux

package fido2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ctap "github.com/jeremyhahn/go-xkms/pkg/fido2"
	"github.com/jeremyhahn/go-xkms/pkg/fido2/uhid"
)

// TestMultiProtocol_HidrawWriteCarriesReportID proves, through the kernel,
// that LinuxHIDDevice.Write prefixes each hidraw write with report ID 0x00
// (Linux Documentation/hid/hidraw.rst "write()"): a virtual FIDO device
// created through /dev/uhid must receive every 64-byte CTAPHID packet byte
// for byte, including an init packet whose channel ID starts with 0x00, which
// the kernel would otherwise take as the report ID and strip. The name
// carries "MultiProtocol" so make integration-test-fido2-multiprotocol runs it.
func TestMultiProtocol_HidrawWriteCarriesReportID(t *testing.T) {
	dev, err := uhid.Open()
	if err != nil {
		t.Skipf("/dev/uhid cannot be opened (%v): the virtual device needs /dev/uhid", err)
	}
	defer dev.Close()

	cfg := uhid.DefaultCreateConfig()
	cfg.Uniq = fmt.Sprintf("RPT%d", os.Getpid())
	if err := dev.Create(cfg); err != nil {
		t.Fatalf("create virtual FIDO device: %v", err)
	}
	dev.SetReadTimeout(5 * time.Second)

	nodePath := waitForHidrawByUniq(t, cfg.Uniq, 5*time.Second)

	hid, err := ctap.NewLinuxHIDDeviceEnumerator().Open(nodePath)
	if err != nil {
		t.Fatalf("open %s: %v", nodePath, err)
	}
	defer hid.Close()

	tests := []struct {
		name   string
		packet []byte
	}{
		{"init packet, channel ID with leading 0x00", initPacket(0x00112233, ctap.CTAPHID_INIT, 0xA5)},
		{"init packet, broadcast channel ID", initPacket(ctap.CIDBroadcast, ctap.CTAPHID_INIT, 0x5A)},
		{"continuation packet", continuationPacket(0x00112233, 0x00, 0x3C)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sent := bytes.Clone(tt.packet)
			n, err := hid.Write(tt.packet)
			if err != nil {
				t.Fatalf("Write: %v", err)
			}
			if n != ctap.HIDPacketSize {
				t.Fatalf("Write returned %d, want %d", n, ctap.HIDPacketSize)
			}

			got, err := dev.ReadOutput()
			if err != nil {
				t.Fatalf("virtual device ReadOutput: %v", err)
			}
			if !bytes.Equal(got, sent) {
				t.Fatalf("virtual device received %d bytes % x, want %d bytes % x", len(got), got, len(sent), sent)
			}
		})
	}
}

// initPacket builds a 64-byte CTAPHID init packet with a filled payload.
func initPacket(cid uint32, cmd byte, fill byte) []byte {
	p := make([]byte, ctap.HIDPacketSize)
	binary.BigEndian.PutUint32(p[0:4], cid)
	p[4] = cmd
	payload := ctap.HIDPacketSize - 7
	binary.BigEndian.PutUint16(p[5:7], uint16(payload))
	for i := 7; i < len(p); i++ {
		p[i] = fill
	}
	return p
}

// continuationPacket builds a 64-byte CTAPHID continuation packet.
func continuationPacket(cid uint32, seq byte, fill byte) []byte {
	p := make([]byte, ctap.HIDPacketSize)
	binary.BigEndian.PutUint32(p[0:4], cid)
	p[4] = seq
	for i := 5; i < len(p); i++ {
		p[i] = fill
	}
	return p
}

// waitForHidrawByUniq returns the /dev/hidraw node whose HID device carries
// the given HID_UNIQ, waiting for the kernel and udev to create it.
func waitForHidrawByUniq(t *testing.T, uniq string, timeout time.Duration) string {
	t.Helper()
	want := "HID_UNIQ=" + uniq
	deadline := time.Now().Add(timeout)
	for {
		entries, _ := os.ReadDir("/sys/class/hidraw")
		for _, e := range entries {
			uevent, err := os.ReadFile(filepath.Join("/sys/class/hidraw", e.Name(), "device", "uevent"))
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(uevent), "\n") {
				if line != want {
					continue
				}
				node := filepath.Join("/dev", e.Name())
				if f, err := os.OpenFile(node, os.O_RDWR, 0); err == nil {
					f.Close()
					return node
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no openable hidraw node with %s after %s", want, timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
