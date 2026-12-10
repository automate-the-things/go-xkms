//go:build tpm_simulator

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

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// selfSignedDeviceCLICert mints a throwaway self-signed certificate for use
// as a canned Finalize response from testutil.FakeACMEDirectory.
func selfSignedDeviceCLICert(t *testing.T, cn string) []byte {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der
}

// iakCertDERFromCSR mints a self-signed certificate for the IAK public key
// packedCSR's TCG-CSR-IDEVID actually carries. go-xkms#1100 made EnrollDevice
// install the issued IAK certificate via TPM2.ProvisionIAKCert, which
// refuses a certificate whose public key does not match the TPM's real IAK
// (validateCertPublicKey, pkg/tpm2/cert_idevid.go) -- a certificate fixed
// before the TPM simulator that owns the real key exists can never pass
// that check, so the IAK certificate a fake ACME server hands back must be
// derived from the CSR the client actually submitted (mirrors
// pkg/acme/client/service.iakCertDERFromCSR).
func iakCertDERFromCSR(packedCSR []byte) ([]byte, error) {
	tcgCSR, err := tpm2.UnmarshalIDevIDCSR(packedCSR)
	if err != nil {
		return nil, err
	}
	unpacked, err := tpm2.UnpackIDevIDCSR(tcgCSR)
	if err != nil {
		return nil, err
	}
	iakPubKey, err := tpm2.ExtractPublicKeyFromTPMPublic(unpacked.CsrContents.AttestPub)
	if err != nil {
		return nil, err
	}

	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "cli-test-iak"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	return x509.CreateCertificate(rand.Reader, template, template, iakPubKey, signer)
}

// setDeviceCLIConfig points viper at a fake ACME directory and a single
// device spec named "edge01" whose TPM is left unset, so it opens and
// provisions the in-process simulator exactly as production configuration
// with no tpm section would.
func setDeviceCLIConfig(t *testing.T, directoryURL, port string) {
	t.Helper()

	viper.Reset()
	setDefaults()
	viper.Set("logging.level", "info")
	viper.Set("storage.options.path", t.TempDir())
	viper.Set("accounts", map[string]interface{}{
		"trusted-ca": map[string]interface{}{
			"directory": directoryURL,
			"email":     "device-cli-test@example.com",
			"key":       map[string]interface{}{"algorithm": "ECDSA", "store": "software"},
		},
	})
	viper.Set("devices", map[string]interface{}{
		"edge01": map[string]interface{}{
			"account":     "trusted-ca",
			"common-name": "edge01.example.com",
			"identifier":  "edge01.example.com",
			"challenge":   map[string]interface{}{"port": port, "timeout": "30s"},
		},
	})
}

// TestDeviceEnrollCmd_Success proves `device enroll <name>` drives a real
// enrollment — TPM 2.0 simulator open/provision plus an in-process fake ACME
// directory offering enroll-01 — end to end through the same service layer
// the daemon and GUI use.
func TestDeviceEnrollCmd_Success(t *testing.T) {
	idevid := selfSignedDeviceCLICert(t, "cli-test-idevid")
	server := testutil.NewFakeACMEDirectory(t,
		[]string{"http-01", "enroll-01", "device-attest-01"}, nil)
	// The IAK certificate must name the TPM simulator's real IAK public
	// key (see iakCertDERFromCSR), which is only known once the simulator
	// under test opens -- so it is computed from the submitted CSR rather
	// than fixed at server construction like idevid above.
	server.SetCertsFromCSR(func(csr []byte) ([][]byte, error) {
		iakDER, err := iakCertDERFromCSR(csr)
		if err != nil {
			return nil, err
		}
		return [][]byte{iakDER, idevid}, nil
	})

	setDeviceCLIConfig(t, server.DirectoryURL(), "19821")

	cmd := deviceEnrollCmd
	cmd.SetContext(context.Background())
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)

	if err := deviceEnrollCmd.RunE(cmd, []string{"edge01"}); err != nil {
		t.Fatalf("expected successful enrollment, got: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "enrolled successfully") {
		t.Errorf("expected success message, got: %q", out)
	}
	if !strings.Contains(out, "cli-test-idevid") {
		t.Errorf("expected IDevID subject in output: %q", out)
	}
}

func TestDeviceEnrollCmd_WritesTheDeviceConfiguration(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "device-config.yaml")
	template, out := enrollWritingDeviceConfiguration(t, outPath)
	assertDeviceConfigurationFile(t, outPath, template)
	if !strings.Contains(out, outPath) {
		t.Errorf("expected the output to name %s: %q", outPath, out)
	}
}

// TestDeviceEnrollCmd_ConfigOutReplacesAnExistingFileAt0600 proves an
// existing --config-out file that is world-readable does not keep its mode:
// the template may carry secrets, so the written file is 0600 whatever was
// there before, and it holds only the new template.
func TestDeviceEnrollCmd_ConfigOutReplacesAnExistingFileAt0600(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "device-config.yaml")
	if err := os.WriteFile(outPath, []byte("an older and much longer configuration\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outPath, 0o644); err != nil {
		t.Fatal(err)
	}
	template, _ := enrollWritingDeviceConfiguration(t, outPath)
	assertDeviceConfigurationFile(t, outPath, template)
	entries, err := os.ReadDir(filepath.Dir(outPath))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the configuration directory holds %d entries, want only the configuration file", len(entries))
	}
}

// assertDeviceConfigurationFile checks path holds exactly template at 0600.
func assertDeviceConfigurationFile(t *testing.T, path string, template []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the written configuration: %v", err)
	}
	if !bytes.Equal(got, template) {
		t.Errorf("written configuration = %q, want %q", got, template)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("configuration file mode = %o, want 600", st.Mode().Perm())
	}
}

// enrollWritingDeviceConfiguration runs device enroll against a fake
// directory that holds a configuration for the device, with --config-out
// set to outPath, and returns the template the server delivered and the
// command's output.
func enrollWritingDeviceConfiguration(t *testing.T, outPath string) ([]byte, string) {
	t.Helper()
	template := []byte("hostname: edge01\n")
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
	server.SetDeviceConfiguration(template)

	setDeviceCLIConfig(t, server.DirectoryURL(), "19823")
	mac := make(net.HardwareAddr, 6)
	if _, err := rand.Read(mac); err != nil {
		t.Fatal(err)
	}
	mac[0] = (mac[0] | 0x02) &^ 0x01
	viper.Set("devices", map[string]interface{}{
		"edge01": map[string]interface{}{
			"account":     "trusted-ca",
			"common-name": "edge01.example.com",
			"identifier":  "edge01.example.com",
			"mac":         mac.String(),
			"challenge":   map[string]interface{}{"port": "19823", "timeout": "30s"},
		},
	})

	cmd := deviceEnrollCmd
	if err := cmd.Flags().Set("config-out", outPath); err != nil {
		t.Fatalf("set --config-out: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Flags().Set("config-out", "") })
	cmd.SetContext(context.Background())
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)

	if err := deviceEnrollCmd.RunE(cmd, []string{"edge01"}); err != nil {
		t.Fatalf("expected successful enrollment, got: %v", err)
	}
	return template, buf.String()
}

// TestDeviceAttestCmd_Success proves `device attest <name>` drives a real
// attestation through the same TPM-simulator path plus a fake ACME
// directory offering device-attest-01.
func TestDeviceAttestCmd_Success(t *testing.T) {
	attestCert := selfSignedDeviceCLICert(t, "cli-test-attest")
	server := testutil.NewFakeACMEDirectory(t,
		[]string{"http-01", "enroll-01", "device-attest-01"},
		[][]byte{attestCert})

	setDeviceCLIConfig(t, server.DirectoryURL(), "19822")

	cmd := deviceAttestCmd
	cmd.SetContext(context.Background())
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)

	if err := deviceAttestCmd.RunE(cmd, []string{"edge01"}); err != nil {
		t.Fatalf("expected successful attestation, got: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "attested successfully") {
		t.Errorf("expected success message, got: %q", out)
	}
	if !strings.Contains(out, "cli-test-attest") {
		t.Errorf("expected subject in output: %q", out)
	}
}
