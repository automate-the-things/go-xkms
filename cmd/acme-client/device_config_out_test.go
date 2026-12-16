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
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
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
// and runs `device enroll edge01 --config-out out`, returning what it wrote
// to stdout and to stderr apart.
func runDeviceEnrollConfigOut(t *testing.T, directoryURL, port, mac, out string) (stdout, stderr string, err error) {
	t.Helper()
	setDeviceCLIConfig(t, directoryURL, port)
	if mac != "" {
		viper.Set("devices.edge01.mac", mac)
	}
	deviceEnrollConfigOut = out
	t.Cleanup(func() { deviceEnrollConfigOut = "" })

	cmd := deviceEnrollCmd
	cmd.SetContext(context.Background())
	outBuf, errBuf := &bytes.Buffer{}, &bytes.Buffer{}
	cmd.SetOut(outBuf)
	cmd.SetErr(errBuf)
	t.Cleanup(func() { cmd.SetOut(nil); cmd.SetErr(nil) })
	err = deviceEnrollCmd.RunE(cmd, []string{"edge01"})
	return outBuf.String(), errBuf.String(), err
}

// TestDeviceEnrollCmd_ConfigOutWritesTheDeviceConfiguration: a device whose
// tenant defined its configuration is enrolled and --config-out holds the
// template, readable by its owner only.
func TestDeviceEnrollCmd_ConfigOutWritesTheDeviceConfiguration(t *testing.T) {
	template := []byte("hostname: edge01\n")
	server := newDeviceCLIConfigServer(t, deviceCLITestMAC, template)
	out := filepath.Join(t.TempDir(), "device.conf")

	stdout, stderr, err := runDeviceEnrollConfigOut(t, server.DirectoryURL(), "19823", deviceCLITestMAC, out)
	if err != nil {
		t.Fatalf("expected successful enrollment, got: %v", err)
	}
	if output := stdout + stderr; !strings.Contains(output, "enrolled successfully") || !strings.Contains(output, out) {
		t.Errorf("expected the success message naming %s, got: %q", out, output)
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

	stdout, stderr, err := runDeviceEnrollConfigOut(t, server.DirectoryURL(), "19824", deviceCLITestMAC, out)
	if !errors.Is(err, client.ErrNoDeviceConfiguration) {
		t.Fatalf("want ErrNoDeviceConfiguration, got: %v", err)
	}
	if !strings.Contains(err.Error(), "endorse-01") {
		t.Errorf("the error must name endorse-01: %v", err)
	}
	if strings.Contains(stdout+stderr, "enrolled") {
		t.Errorf("nothing is enrolled, got: %q", stdout+stderr)
	}
	// The request is on stdout alone: an operator capturing stdout for the
	// approval captures it.
	if strings.Contains(stderr, "Endorsement request") {
		t.Errorf("the endorsement request must not go to stderr, got: %q", stderr)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Errorf("no configuration file may be written, stat: %v", statErr)
	}
	assertPrintsEndorsementRequest(t, stdout, deviceCLITestMAC)
}


// failingWriter refuses every write, as a closed stdout does.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errStdoutClosed }

var errStdoutClosed = errors.New("stdout closed")

// TestDeviceEnrollCmd_EndorsementRequestWriteFailureIsReported proves a
// failed write of the endorsement request is not dropped: the error names it
// and still carries the endorse-01 handoff.
func TestDeviceEnrollCmd_EndorsementRequestWriteFailureIsReported(t *testing.T) {
	server := newDeviceCLIConfigServer(t, "", nil)
	setDeviceCLIConfig(t, server.DirectoryURL(), "19825")
	viper.Set("devices.edge01.mac", deviceCLITestMAC)

	cmd := deviceEnrollCmd
	cmd.SetContext(context.Background())
	cmd.SetOut(failingWriter{})
	cmd.SetErr(&bytes.Buffer{})
	t.Cleanup(func() { cmd.SetOut(nil); cmd.SetErr(nil) })
	err := deviceEnrollCmd.RunE(cmd, []string{"edge01"})
	if !errors.Is(err, client.ErrNoDeviceConfiguration) {
		t.Fatalf("want ErrNoDeviceConfiguration, got: %v", err)
	}
	if !errors.Is(err, errStdoutClosed) {
		t.Fatalf("the failed write of the endorsement request must be reported, got: %v", err)
	}
	if !strings.Contains(err.Error(), "endorsement request") {
		t.Errorf("the error must name the endorsement request, got: %v", err)
	}
}

// assertPrintsEndorsementRequest checks that stdout hands the device to
// endorse-01 with an endorsement request for mac.
func assertPrintsEndorsementRequest(t *testing.T, stdout, mac string) {
	t.Helper()
	const label = "  Endorsement request: "
	i := strings.Index(stdout, label)
	if i < 0 || !strings.Contains(stdout, "goes to endorse-01") {
		t.Fatalf("the command must print the endorse-01 endorsement request, got: %q", stdout)
	}
	line, _, _ := strings.Cut(stdout[i+len(label):], "\n")
	req, err := endorsement.ParseRequest(line)
	if err != nil {
		t.Fatalf("the printed endorsement request does not parse: %v (%q)", err, line)
	}
	if req.MAC.String() != mac {
		t.Errorf("endorsement request MAC = %s, want %s", req.MAC, mac)
	}
	if len(req.EKPublic) == 0 {
		t.Error("the endorsement request names no EK")
	}
}

// TestDeviceEnrollCmd_ConfigOutWithoutMACIsRefused: --config-out for a
// spec that names no MAC is refused before anything is enrolled.
func TestDeviceEnrollCmd_ConfigOutWithoutMACIsRefused(t *testing.T) {
	server := newDeviceCLIConfigServer(t, deviceCLITestMAC, []byte("template"))
	out := filepath.Join(t.TempDir(), "device.conf")

	stdout, stderr, err := runDeviceEnrollConfigOut(t, server.DirectoryURL(), "19825", "", out)
	if !errors.Is(err, errConfigOutWithoutMAC) {
		t.Fatalf("want errConfigOutWithoutMAC, got: %v", err)
	}
	if strings.Contains(stdout+stderr, "enrolled") {
		t.Errorf("nothing is enrolled, got: %q", stdout+stderr)
	}
	if ids := server.OrderedIdentifiers(); len(ids) != 1 || ids[0].Value != "device-under-test" {
		t.Errorf("no order may be placed, the server saw identifiers %+v", ids)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Errorf("no configuration file may be written, stat: %v", statErr)
	}
}
