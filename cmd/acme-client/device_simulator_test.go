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
	"encoding/pem"
	"io/fs"
	"math/big"
	"net"
	"net/http"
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

	outPath := filepath.Join(t.TempDir(), "device-config.yaml")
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
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read the written configuration: %v", err)
	}
	if !bytes.Equal(got, template) {
		t.Errorf("written configuration = %q, want %q", got, template)
	}
	st, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("configuration file mode = %o, want 600", st.Mode().Perm())
	}
	if out := buf.String(); !strings.Contains(out, outPath) {
		t.Errorf("expected the output to name %s: %q", outPath, out)
	}
}

// setDeviceCLIMAC gives the "edge01" device spec setDeviceCLIConfig wrote a
// random locally administered MAC, so the enrollment asks the server for the
// device's configuration.
func setDeviceCLIMAC(t *testing.T, port string) {
	t.Helper()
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
			"challenge":   map[string]interface{}{"port": port, "timeout": "30s"},
		},
	})
}

// runDeviceEnrollWithConfigOut runs `device enroll edge01 --config-out
// outPath` and returns its output and error.
func runDeviceEnrollWithConfigOut(t *testing.T, outPath string) (string, error) {
	t.Helper()
	cmd := deviceEnrollCmd
	if err := cmd.Flags().Set("config-out", outPath); err != nil {
		t.Fatalf("set --config-out: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Flags().Set("config-out", "") })
	cmd.SetContext(context.Background())
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	err := deviceEnrollCmd.RunE(cmd, []string{"edge01"})
	return buf.String(), err
}

// certificateFilesUnder lists the files under root that hold an X.509
// certificate (PEM or DER).
func certificateFilesUnder(t *testing.T, root string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if _, derErr := x509.ParseCertificate(data); derErr == nil {
			found = append(found, path)
			return nil
		}
		for rest := data; ; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				return nil
			}
			if block.Type == "CERTIFICATE" {
				found = append(found, path)
				return nil
			}
		}
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return found
}

// TestDeviceEnrollCmd_NoConfigurationNamesEndorse01: the server holds no
// configuration for the device, so the CLI fails naming endorse-01, the
// order is never finalized, and nothing is written.
func TestDeviceEnrollCmd_NoConfigurationNamesEndorse01(t *testing.T) {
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
	// No SetDeviceConfiguration: the server answers the no-configuration
	// problem.

	setDeviceCLIConfig(t, server.DirectoryURL(), "19824")
	setDeviceCLIMAC(t, "19824")
	storageDir := viper.GetString("storage.options.path")
	outDir := t.TempDir()
	outPath := filepath.Join(outDir, "device-config.yaml")

	out, err := runDeviceEnrollWithConfigOut(t, outPath)
	if err == nil {
		t.Fatalf("expected the enrollment to fail; output: %q", out)
	}
	if !strings.Contains(err.Error(), "endorse-01") {
		t.Errorf("expected the error to name endorse-01, got: %v", err)
	}
	if strings.Contains(out, "enrolled") || strings.Contains(out, "IDevID Subject") {
		t.Errorf("expected no enrollment output, got: %q", out)
	}
	if server.OrderFinalized() {
		t.Error("the order was finalized: a certificate was issued")
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Errorf("expected no configuration file, stat: %v", statErr)
	}
	for _, root := range []string{storageDir, outDir} {
		if files := certificateFilesUnder(t, root); len(files) != 0 {
			t.Errorf("expected no certificate file under %s, found %v", root, files)
		}
	}
}

// TestDeviceEnrollCmd_DownloadFailureReturnsTheCertificates: the
// configuration download fails after finalize, so the CLI prints the issued
// certificates and returns the download error, writing no configuration.
func TestDeviceEnrollCmd_DownloadFailureReturnsTheCertificates(t *testing.T) {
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
	server.SetDeviceConfiguration([]byte("hostname: edge01\n"))
	server.FailDeviceConfigurationDownload(http.StatusInternalServerError)

	setDeviceCLIConfig(t, server.DirectoryURL(), "19825")
	setDeviceCLIMAC(t, "19825")
	outPath := filepath.Join(t.TempDir(), "device-config.yaml")

	out, err := runDeviceEnrollWithConfigOut(t, outPath)
	if err == nil {
		t.Fatalf("expected the download failure to be returned; output: %q", out)
	}
	if !strings.Contains(err.Error(), "configuration download failed") {
		t.Errorf("expected the error to name the failed download, got: %v", err)
	}
	if !server.OrderFinalized() {
		t.Error("expected the order to be finalized before the download")
	}
	if !strings.Contains(out, "cli-test-idevid") || !strings.Contains(out, "IAK Subject") {
		t.Errorf("expected the issued certificates in the output: %q", out)
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Errorf("expected no configuration file, stat: %v", statErr)
	}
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
