//go:build tpm_simulator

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

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"

	testutil "github.com/jeremyhahn/go-xkms/internal/acmetestutil"
	"github.com/jeremyhahn/go-xkms/pkg/acme/client"
)

const deviceCLITestMAC = "02:00:5e:10:00:21"

// newDeviceCLIConfigServer starts a fake ACME directory issuing the
// simulator's real IAK key; with mac set it holds template as the
// configuration of that device.
func newDeviceCLIConfigServer(t *testing.T, mac string, template []byte) *testutil.FakeACMEDirectory {
	t.Helper()
	idevid := selfSignedDeviceCLICert(t, "cli-test-idevid")
	server := testutil.NewFakeACMEDirectory(t,
		[]string{"http-01", "enroll-01", "device-attest-01"}, nil)
	server.SetCertsFromCSR(func(csr []byte) ([][]byte, error) {
		iakDER, err := iakCertDERFromCSR(csr)
		if err != nil {
			return nil, err
		}
		return [][]byte{iakDER, idevid}, nil
	})
	if mac != "" {
		if err := server.SetDeviceConfiguration(mac, template); err != nil {
			t.Fatalf("define device configuration: %v", err)
		}
	}
	return server
}

// runDeviceEnrollConfigOut configures edge01 with mac against directoryURL
// and runs `device enroll edge01 --config-out out`.
func runDeviceEnrollConfigOut(t *testing.T, directoryURL, port, mac, out string) (string, error) {
	t.Helper()
	setDeviceCLIConfig(t, directoryURL, port)
	if mac != "" {
		viper.Set("devices.edge01.mac", mac)
	}
	deviceEnrollConfigOut = out
	t.Cleanup(func() { deviceEnrollConfigOut = "" })

	cmd := deviceEnrollCmd
	cmd.SetContext(context.Background())
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	err := deviceEnrollCmd.RunE(cmd, []string{"edge01"})
	return buf.String(), err
}

// TestDeviceEnrollCmd_ConfigOutWritesTheDeviceConfiguration: a device whose
// tenant defined its configuration is enrolled and --config-out holds the
// template, readable by its owner only.
func TestDeviceEnrollCmd_ConfigOutWritesTheDeviceConfiguration(t *testing.T) {
	template := []byte("hostname: edge01\n")
	server := newDeviceCLIConfigServer(t, deviceCLITestMAC, template)
	out := filepath.Join(t.TempDir(), "device.conf")

	stdout, err := runDeviceEnrollConfigOut(t, server.DirectoryURL(), "19823", deviceCLITestMAC, out)
	if err != nil {
		t.Fatalf("expected successful enrollment, got: %v", err)
	}
	if !strings.Contains(stdout, "enrolled successfully") || !strings.Contains(stdout, out) {
		t.Errorf("expected the success message naming %s, got: %q", out, stdout)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read device configuration: %v", err)
	}
	if !bytes.Equal(got, template) {
		t.Errorf("device configuration = %q, want %q", got, template)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatalf("stat device configuration: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("device configuration mode = %o, want 600", mode)
	}
}

// TestDeviceEnrollCmd_NoConfigurationWritesNothing: a device with no
// configuration is issued nothing, the command fails naming endorse-01, and
// no configuration file is written.
func TestDeviceEnrollCmd_NoConfigurationWritesNothing(t *testing.T) {
	server := newDeviceCLIConfigServer(t, "", nil)
	out := filepath.Join(t.TempDir(), "device.conf")

	stdout, err := runDeviceEnrollConfigOut(t, server.DirectoryURL(), "19824", deviceCLITestMAC, out)
	if !errors.Is(err, client.ErrNoDeviceConfiguration) {
		t.Fatalf("want ErrNoDeviceConfiguration, got: %v", err)
	}
	if !strings.Contains(err.Error(), "endorse-01") {
		t.Errorf("the error must name endorse-01: %v", err)
	}
	if strings.Contains(stdout, "enrolled") {
		t.Errorf("nothing is enrolled, got: %q", stdout)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Errorf("no configuration file may be written, stat: %v", statErr)
	}
}

// TestDeviceEnrollCmd_ConfigOutWithoutMACIsRefused: --config-out for a
// spec that names no MAC is refused before anything is enrolled.
func TestDeviceEnrollCmd_ConfigOutWithoutMACIsRefused(t *testing.T) {
	server := newDeviceCLIConfigServer(t, deviceCLITestMAC, []byte("template"))
	out := filepath.Join(t.TempDir(), "device.conf")

	stdout, err := runDeviceEnrollConfigOut(t, server.DirectoryURL(), "19825", "", out)
	if !errors.Is(err, errConfigOutWithoutMAC) {
		t.Fatalf("want errConfigOutWithoutMAC, got: %v", err)
	}
	if strings.Contains(stdout, "enrolled") {
		t.Errorf("nothing is enrolled, got: %q", stdout)
	}
	if ids := server.OrderedIdentifiers(); len(ids) != 1 || ids[0].Value != "device-under-test" {
		t.Errorf("no order may be placed, the server saw identifiers %+v", ids)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Errorf("no configuration file may be written, stat: %v", statErr)
	}
}
