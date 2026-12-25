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
	"errors"
	"os"
	"path/filepath"
	"testing"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// TCG CA Command Structure Tests
// =============================================================================

func TestCATCGCmd_Exists(t *testing.T) {
	assert.NotNil(t, caTCGCmd)
	assert.Equal(t, "tcg", caTCGCmd.Use)
	assert.NotEmpty(t, caTCGCmd.Short)
}

func TestCATCGCmd_HasSubcommands(t *testing.T) {
	expected := []string{"issue-ek", "sign-csr", "enroll"}
	found := make(map[string]bool)
	for _, cmd := range caTCGCmd.Commands() {
		found[cmd.Name()] = true
	}
	for _, name := range expected {
		assert.True(t, found[name], "expected subcommand %q not found", name)
	}
	// Owner ruling 2026 (#3013): issue-ak is disabled.
	assert.False(t, found["issue-ak"], "issue-ak must not be registered")
}

// runCATCGIssueAK runs "xkmsctl ca tcg issue-ak" with the extra args through
// the real command tree and returns the error and combined output.
func runCATCGIssueAK(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	defer func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs([]string{})
	}()
	rootCmd.SetArgs(append([]string{"ca", "tcg", "issue-ak"}, args...))
	err := rootCmd.Execute()
	return buf.String(), err
}

// assertIssueAKUnknown asserts "xkmsctl ca tcg issue-ak" is an unknown
// command: owner ruling 2026 (#3013) disabled the standalone AK certificate
// command.
func assertIssueAKUnknown(t *testing.T, args ...string) {
	t.Helper()
	out, err := runCATCGIssueAK(t, args...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "issue-ak"`)
	assert.NotContains(t, out, "AK Certificate Issued")
}

func TestCATCGIssueEKCmd_RequiredFlags(t *testing.T) {
	assert.NotNil(t, caTCGIssueEKCmd.Flags().Lookup("cn"))
	assert.NotNil(t, caTCGIssueEKCmd.Flags().Lookup("ek-pub"))
}

func TestCATCGIssueAKCmd_RequiredFlags(t *testing.T) {
	// The --cn and --pub flags went with the command: naming them is now an
	// unknown flag on "ca tcg", and the bare verb an unknown command.
	_, err := runCATCGIssueAK(t, "--cn", "Device-001-AK", "--pub", "ak_pub.der")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown flag: --cn")
	assertIssueAKUnknown(t)
}

func TestCATCGSignCSRCmd_RequiredFlags(t *testing.T) {
	assert.NotNil(t, caTCGSignCSRCmd.Flags().Lookup("cn"))
	assert.NotNil(t, caTCGSignCSRCmd.Flags().Lookup("csr"))
}

func TestCATCGEnrollCmd_RequiredFlags(t *testing.T) {
	assert.NotNil(t, caTCGEnrollCmd.Flags().Lookup("cn"))
	assert.NotNil(t, caTCGEnrollCmd.Flags().Lookup("packed-csr"))
}

// =============================================================================
// issueEKCertificate tests
// =============================================================================

func TestIssueEKCertificate_TextOutput_Success(t *testing.T) {
	mc := newMockCAClient()
	mc.issueEKResp = &transport.IssueEKCertificateResponse{
		CertificatePEM: []byte("ek-cert-pem"),
		SerialNumber:   "EK01",
	}
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	ekPubFile := filepath.Join(tmpDir, "ek_pub.der")
	require.NoError(t, os.WriteFile(ekPubFile, []byte("ek-pub-key"), 0644))

	oldEKPub := tcgEKPubFile
	tcgEKPubFile = ekPubFile
	oldOutput := tcgOutputFile
	tcgOutputFile = ""
	defer func() { tcgEKPubFile = oldEKPub; tcgOutputFile = oldOutput }()

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	issueEKCertificate(cfg, printer)

	w.Close()
	os.Stdout = old
	var stdoutBuf bytes.Buffer
	stdoutBuf.ReadFrom(r)

	assert.Contains(t, stdoutBuf.String(), "EK01")
	assert.Contains(t, stdoutBuf.String(), "ek-cert-pem")
}

func TestIssueEKCertificate_JSONOutput_Success(t *testing.T) {
	mc := newMockCAClient()
	mc.issueEKResp = &transport.IssueEKCertificateResponse{
		CertificatePEM: []byte("ek-pem"),
		SerialNumber:   "EK02",
	}
	cfg, _ := setupCATest(t, mc, "json")

	tmpDir := t.TempDir()
	ekPubFile := filepath.Join(tmpDir, "ek_pub.der")
	require.NoError(t, os.WriteFile(ekPubFile, []byte("key"), 0644))

	oldEKPub := tcgEKPubFile
	tcgEKPubFile = ekPubFile
	oldOutput := tcgOutputFile
	tcgOutputFile = ""
	defer func() { tcgEKPubFile = oldEKPub; tcgOutputFile = oldOutput }()

	var buf bytes.Buffer
	printer := NewPrinter("json", &buf)
	issueEKCertificate(cfg, printer)

	assert.Contains(t, buf.String(), "EK02")
	assert.Contains(t, buf.String(), "certificate_pem")
}

func TestIssueEKCertificate_WriteToFile(t *testing.T) {
	mc := newMockCAClient()
	mc.issueEKResp = &transport.IssueEKCertificateResponse{
		CertificatePEM: []byte("ek-cert-data"),
		SerialNumber:   "EK03",
	}
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	ekPubFile := filepath.Join(tmpDir, "ek_pub.der")
	require.NoError(t, os.WriteFile(ekPubFile, []byte("key"), 0644))
	outFile := filepath.Join(tmpDir, "ek_cert.pem")

	oldEKPub := tcgEKPubFile
	tcgEKPubFile = ekPubFile
	oldOutput := tcgOutputFile
	tcgOutputFile = outFile
	defer func() { tcgEKPubFile = oldEKPub; tcgOutputFile = oldOutput }()

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	issueEKCertificate(cfg, printer)

	w.Close()
	os.Stdout = old
	var stdoutBuf bytes.Buffer
	stdoutBuf.ReadFrom(r)

	data, err := os.ReadFile(outFile)
	require.NoError(t, err)
	assert.Equal(t, "ek-cert-data", string(data))
}

func TestIssueEKCertificate_JSONOutput_WithOutputFile(t *testing.T) {
	mc := newMockCAClient()
	mc.issueEKResp = &transport.IssueEKCertificateResponse{
		CertificatePEM: []byte("pem"),
		SerialNumber:   "EK04",
	}
	cfg, _ := setupCATest(t, mc, "json")

	tmpDir := t.TempDir()
	ekPubFile := filepath.Join(tmpDir, "ek_pub.der")
	require.NoError(t, os.WriteFile(ekPubFile, []byte("key"), 0644))
	outFile := filepath.Join(tmpDir, "ek.pem")

	oldEKPub := tcgEKPubFile
	tcgEKPubFile = ekPubFile
	oldOutput := tcgOutputFile
	tcgOutputFile = outFile
	defer func() { tcgEKPubFile = oldEKPub; tcgOutputFile = oldOutput }()

	var buf bytes.Buffer
	printer := NewPrinter("json", &buf)
	issueEKCertificate(cfg, printer)

	assert.Contains(t, buf.String(), "cert_file")
}

func TestIssueEKCertificate_MissingKeyFile(t *testing.T) {
	mc := newMockCAClient()
	cfg, _ := setupCATest(t, mc, "text")

	oldEKPub := tcgEKPubFile
	tcgEKPubFile = "/nonexistent/key.der"
	defer func() { tcgEKPubFile = oldEKPub }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		issueEKCertificate(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

func TestIssueEKCertificate_ClientError(t *testing.T) {
	cfg := NewConfig()
	cfg.OutputFormat = "text"
	cfg.ClientFactory = func(_ *Config) (client.Client, error) {
		return nil, errors.New("fail")
	}
	origConfig := globalConfig
	globalConfig = cfg
	defer func() { globalConfig = origConfig }()

	tmpDir := t.TempDir()
	ekPubFile := filepath.Join(tmpDir, "ek_pub.der")
	require.NoError(t, os.WriteFile(ekPubFile, []byte("key"), 0644))
	oldEKPub := tcgEKPubFile
	tcgEKPubFile = ekPubFile
	defer func() { tcgEKPubFile = oldEKPub }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		issueEKCertificate(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

func TestIssueEKCertificate_ConnectError(t *testing.T) {
	mc := newMockCAClient()
	mc.connectErr = errors.New("connect fail")
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	ekPubFile := filepath.Join(tmpDir, "ek_pub.der")
	require.NoError(t, os.WriteFile(ekPubFile, []byte("key"), 0644))
	oldEKPub := tcgEKPubFile
	tcgEKPubFile = ekPubFile
	defer func() { tcgEKPubFile = oldEKPub }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		issueEKCertificate(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

func TestIssueEKCertificate_APIError(t *testing.T) {
	mc := newMockCAClient()
	mc.issueEKErr = errors.New("issue ek error")
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	ekPubFile := filepath.Join(tmpDir, "ek_pub.der")
	require.NoError(t, os.WriteFile(ekPubFile, []byte("key"), 0644))
	oldEKPub := tcgEKPubFile
	tcgEKPubFile = ekPubFile
	defer func() { tcgEKPubFile = oldEKPub }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		issueEKCertificate(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

// =============================================================================
// issueAKCertificate tests
// =============================================================================

// The tests below kept their scenarios from before owner ruling 2026
// (#3013); each now asserts "ca tcg issue-ak" is an unknown command and that
// nothing reaches the client or the output file.

func TestIssueAKCertificate_TextOutput_Success(t *testing.T) {
	mc := newMockCAClient()
	mc.issueAKResp = &transport.IssueAKCertificateResponse{
		CertificatePEM: []byte("ak-cert-pem"),
		SerialNumber:   "AK01",
	}
	setupCATest(t, mc, "text")

	assertIssueAKUnknown(t)
}

func TestIssueAKCertificate_JSONOutput_Success(t *testing.T) {
	mc := newMockCAClient()
	mc.issueAKResp = &transport.IssueAKCertificateResponse{
		CertificatePEM: []byte("ak-pem"),
		SerialNumber:   "AK02",
	}
	setupCATest(t, mc, "json")

	out, err := runCATCGIssueAK(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "issue-ak"`)
	assert.NotContains(t, out, "AK02")
}

func TestIssueAKCertificate_WriteToFile(t *testing.T) {
	mc := newMockCAClient()
	mc.issueAKResp = &transport.IssueAKCertificateResponse{
		CertificatePEM: []byte("ak-cert-data"),
		SerialNumber:   "AK03",
	}
	setupCATest(t, mc, "text")

	outFile := filepath.Join(t.TempDir(), "ak_cert.pem")
	_, err := runCATCGIssueAK(t, "--output", outFile)
	require.Error(t, err)

	assertIssueAKUnknown(t)
	_, statErr := os.Stat(outFile)
	assert.True(t, os.IsNotExist(statErr), "no certificate file may be written")
}

func TestIssueAKCertificate_MissingKeyFile(t *testing.T) {
	mc := newMockCAClient()
	setupCATest(t, mc, "text")

	assertIssueAKUnknown(t)
}

func TestIssueAKCertificate_ClientError(t *testing.T) {
	cfg := NewConfig()
	cfg.OutputFormat = "text"
	cfg.ClientFactory = func(_ *Config) (client.Client, error) {
		return nil, errors.New("fail")
	}
	origConfig := globalConfig
	globalConfig = cfg
	defer func() { globalConfig = origConfig }()

	assertIssueAKUnknown(t)
}

func TestIssueAKCertificate_ConnectError(t *testing.T) {
	mc := newMockCAClient()
	mc.connectErr = errors.New("connect fail")
	setupCATest(t, mc, "text")

	assertIssueAKUnknown(t)
}

func TestIssueAKCertificate_APIError(t *testing.T) {
	mc := newMockCAClient()
	mc.issueAKErr = errors.New("issue ak error")
	setupCATest(t, mc, "text")

	assertIssueAKUnknown(t)
}

// =============================================================================
// =============================================================================
// signTCGCSR tests
// =============================================================================

func TestSignTCGCSR_TextOutput_Success(t *testing.T) {
	mc := newMockCAClient()
	mc.signTCGResp = &transport.SignTCGCSRResponse{
		IAKCertDER:    []byte("iak-cert-der"),
		IDevIDCertDER: []byte("idevid-cert-der"),
	}
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "tcg_csr.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("tcg-csr-data"), 0644))

	oldCSR := tcgCSRFile
	tcgCSRFile = csrFile
	oldOutput := tcgOutputFile
	tcgOutputFile = ""
	defer func() { tcgCSRFile = oldCSR; tcgOutputFile = oldOutput }()

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	signTCGCSR(cfg, printer)

	w.Close()
	os.Stdout = old
	var stdoutBuf bytes.Buffer
	stdoutBuf.ReadFrom(r)

	output := stdoutBuf.String()
	assert.Contains(t, output, "IAK Certificate")
	assert.Contains(t, output, "IDevID Certificate")
}

func TestSignTCGCSR_JSONOutput_Success(t *testing.T) {
	mc := newMockCAClient()
	mc.signTCGResp = &transport.SignTCGCSRResponse{
		IAKCertDER:    []byte("iak"),
		IDevIDCertDER: []byte("idevid"),
	}
	cfg, _ := setupCATest(t, mc, "json")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "tcg_csr.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("data"), 0644))

	oldCSR := tcgCSRFile
	tcgCSRFile = csrFile
	oldOutput := tcgOutputFile
	tcgOutputFile = ""
	defer func() { tcgCSRFile = oldCSR; tcgOutputFile = oldOutput }()

	var buf bytes.Buffer
	printer := NewPrinter("json", &buf)
	signTCGCSR(cfg, printer)

	assert.Contains(t, buf.String(), "iak_cert_size")
	assert.Contains(t, buf.String(), "idevid_cert_size")
}

func TestSignTCGCSR_WriteToDirectory(t *testing.T) {
	mc := newMockCAClient()
	mc.signTCGResp = &transport.SignTCGCSRResponse{
		IAKCertDER:    []byte("iak-data"),
		IDevIDCertDER: []byte("idevid-data"),
	}
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "tcg_csr.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("csr"), 0644))
	outDir := filepath.Join(tmpDir, "output")

	oldCSR := tcgCSRFile
	tcgCSRFile = csrFile
	oldOutput := tcgOutputFile
	tcgOutputFile = outDir
	defer func() { tcgCSRFile = oldCSR; tcgOutputFile = oldOutput }()

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	signTCGCSR(cfg, printer)

	w.Close()
	os.Stdout = old
	var stdoutBuf bytes.Buffer
	stdoutBuf.ReadFrom(r)

	iakData, err := os.ReadFile(filepath.Join(outDir, "iak_cert.der"))
	require.NoError(t, err)
	assert.Equal(t, "iak-data", string(iakData))

	idevidData, err := os.ReadFile(filepath.Join(outDir, "idevid_cert.der"))
	require.NoError(t, err)
	assert.Equal(t, "idevid-data", string(idevidData))
}

func TestSignTCGCSR_MissingCSRFile(t *testing.T) {
	mc := newMockCAClient()
	cfg, _ := setupCATest(t, mc, "text")

	oldCSR := tcgCSRFile
	tcgCSRFile = "/nonexistent/csr.bin"
	defer func() { tcgCSRFile = oldCSR }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		signTCGCSR(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

func TestSignTCGCSR_ClientError(t *testing.T) {
	cfg := NewConfig()
	cfg.OutputFormat = "text"
	cfg.ClientFactory = func(_ *Config) (client.Client, error) {
		return nil, errors.New("fail")
	}
	origConfig := globalConfig
	globalConfig = cfg
	defer func() { globalConfig = origConfig }()

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "csr.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("data"), 0644))
	oldCSR := tcgCSRFile
	tcgCSRFile = csrFile
	defer func() { tcgCSRFile = oldCSR }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		signTCGCSR(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

func TestSignTCGCSR_ConnectError(t *testing.T) {
	mc := newMockCAClient()
	mc.connectErr = errors.New("connect fail")
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "csr.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("data"), 0644))
	oldCSR := tcgCSRFile
	tcgCSRFile = csrFile
	defer func() { tcgCSRFile = oldCSR }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		signTCGCSR(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

func TestSignTCGCSR_APIError(t *testing.T) {
	mc := newMockCAClient()
	mc.signTCGErr = errors.New("sign error")
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "csr.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("data"), 0644))
	oldCSR := tcgCSRFile
	tcgCSRFile = csrFile
	defer func() { tcgCSRFile = oldCSR }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		signTCGCSR(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

func TestSignTCGCSR_JSONOutput_WithOutputDir(t *testing.T) {
	mc := newMockCAClient()
	mc.signTCGResp = &transport.SignTCGCSRResponse{
		IAKCertDER:    []byte("iak"),
		IDevIDCertDER: []byte("idevid"),
	}
	cfg, _ := setupCATest(t, mc, "json")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "csr.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("data"), 0644))
	outDir := filepath.Join(tmpDir, "out")

	oldCSR := tcgCSRFile
	tcgCSRFile = csrFile
	oldOutput := tcgOutputFile
	tcgOutputFile = outDir
	defer func() { tcgCSRFile = oldCSR; tcgOutputFile = oldOutput }()

	var buf bytes.Buffer
	printer := NewPrinter("json", &buf)
	signTCGCSR(cfg, printer)

	assert.Contains(t, buf.String(), "iak_cert_file")
	assert.Contains(t, buf.String(), "idevid_cert_file")
}

// =============================================================================
// writeTCGCSROutput tests
// =============================================================================

func TestWriteTCGCSROutput_Success(t *testing.T) {
	tmpDir := t.TempDir()
	outDir := filepath.Join(tmpDir, "certs")

	err := writeTCGCSROutput(outDir, []byte("iak-data"), []byte("idevid-data"))
	require.NoError(t, err)

	iak, err := os.ReadFile(filepath.Join(outDir, "iak_cert.der"))
	require.NoError(t, err)
	assert.Equal(t, "iak-data", string(iak))

	idevid, err := os.ReadFile(filepath.Join(outDir, "idevid_cert.der"))
	require.NoError(t, err)
	assert.Equal(t, "idevid-data", string(idevid))
}

func TestWriteTCGCSROutput_InvalidDirectory(t *testing.T) {
	err := writeTCGCSROutput("/proc/nonexistent/impossible", []byte("a"), []byte("b"))
	assert.Error(t, err)
}

// =============================================================================
// enrollDevice tests
// =============================================================================

func TestEnrollDevice_TextOutput_Success(t *testing.T) {
	mc := newMockCAClient()
	mc.enrollResp = &transport.EnrollDeviceResponse{
		EnrollmentID:    "enrollment-1",
		CredentialBlob:  []byte("blob"),
		EncryptedSecret: []byte("secret"),
	}
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "packed.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("packed-csr"), 0644))

	oldCSR := tcgPackedCSR
	tcgPackedCSR = csrFile
	oldOutput := tcgOutputFile
	tcgOutputFile = ""
	defer func() { tcgPackedCSR = oldCSR; tcgOutputFile = oldOutput }()

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	enrollDevice(cfg, printer)

	w.Close()
	os.Stdout = old
	var stdoutBuf bytes.Buffer
	stdoutBuf.ReadFrom(r)

	output := stdoutBuf.String()
	assert.Contains(t, output, "Device Enrollment Challenge")
	assert.Contains(t, output, "enrollment-1")
	assert.Contains(t, output, "Credential Blob")
	assert.Contains(t, output, "Encrypted Secret")
	assert.NotContains(t, output, "IAK Certificate")
}

func TestEnrollDevice_JSONOutput_Success(t *testing.T) {
	mc := newMockCAClient()
	mc.enrollResp = &transport.EnrollDeviceResponse{
		EnrollmentID:    "enrollment-1",
		CredentialBlob:  []byte("blob"),
		EncryptedSecret: []byte("secret"),
	}
	cfg, _ := setupCATest(t, mc, "json")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "packed.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("data"), 0644))

	oldCSR := tcgPackedCSR
	tcgPackedCSR = csrFile
	oldOutput := tcgOutputFile
	tcgOutputFile = ""
	defer func() { tcgPackedCSR = oldCSR; tcgOutputFile = oldOutput }()

	var buf bytes.Buffer
	printer := NewPrinter("json", &buf)
	enrollDevice(cfg, printer)

	output := buf.String()
	assert.Contains(t, output, "enrollment-1")
	assert.Contains(t, output, "credential_blob_size")
	assert.NotContains(t, output, "iak_cert_size")
}

func TestEnrollDevice_WriteToDirectory(t *testing.T) {
	mc := newMockCAClient()
	mc.enrollResp = &transport.EnrollDeviceResponse{
		EnrollmentID:    "enrollment-1",
		CredentialBlob:  []byte("blob-data"),
		EncryptedSecret: []byte("secret-data"),
	}
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "packed.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("csr"), 0644))
	outDir := filepath.Join(tmpDir, "enrollment")

	oldCSR := tcgPackedCSR
	tcgPackedCSR = csrFile
	oldOutput := tcgOutputFile
	tcgOutputFile = outDir
	defer func() { tcgPackedCSR = oldCSR; tcgOutputFile = oldOutput }()

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	enrollDevice(cfg, printer)

	w.Close()
	os.Stdout = old
	var stdoutBuf bytes.Buffer
	stdoutBuf.ReadFrom(r)

	_, err := os.Stat(filepath.Join(outDir, "iak_cert.der"))
	assert.True(t, os.IsNotExist(err), "enroll must write no certificate")

	blob, err := os.ReadFile(filepath.Join(outDir, "credential_blob.bin"))
	require.NoError(t, err)
	assert.Equal(t, "blob-data", string(blob))

	secret, err := os.ReadFile(filepath.Join(outDir, "encrypted_secret.bin"))
	require.NoError(t, err)
	assert.Equal(t, "secret-data", string(secret))
}

func TestCompleteEnrollment_WritesCertificates(t *testing.T) {
	mc := newMockCAClient()
	mc.completeResp = &transport.CompleteDeviceEnrollmentResponse{
		IAKCertDER:    []byte("iak-data"),
		IDevIDCertDER: []byte("idevid-data"),
	}
	cfg, _ := setupCATest(t, mc, "json")

	tmpDir := t.TempDir()
	secretFile := filepath.Join(tmpDir, "activated.bin")
	require.NoError(t, os.WriteFile(secretFile, []byte("activated"), 0600))
	outDir := filepath.Join(tmpDir, "certs")

	oldID, oldSecret, oldOutput := tcgEnrollmentID, tcgActivatedSecret, tcgOutputFile
	tcgEnrollmentID, tcgActivatedSecret, tcgOutputFile = "enrollment-1", secretFile, outDir
	defer func() { tcgEnrollmentID, tcgActivatedSecret, tcgOutputFile = oldID, oldSecret, oldOutput }()

	var buf bytes.Buffer
	completeEnrollment(cfg, NewPrinter("json", &buf))

	require.NotNil(t, mc.completeReq)
	assert.Equal(t, "enrollment-1", mc.completeReq.EnrollmentID)
	assert.Equal(t, []byte("activated"), mc.completeReq.ActivatedSecret)
	assert.Contains(t, buf.String(), "iak_cert_size")

	iak, err := os.ReadFile(filepath.Join(outDir, "iak_cert.der"))
	require.NoError(t, err)
	assert.Equal(t, "iak-data", string(iak))
	idevid, err := os.ReadFile(filepath.Join(outDir, "idevid_cert.der"))
	require.NoError(t, err)
	assert.Equal(t, "idevid-data", string(idevid))
}

func TestCompleteEnrollment_Errors(t *testing.T) {
	tmpDir := t.TempDir()
	secretFile := filepath.Join(tmpDir, "activated.bin")
	require.NoError(t, os.WriteFile(secretFile, []byte("activated"), 0600))

	oldID, oldSecret, oldOutput := tcgEnrollmentID, tcgActivatedSecret, tcgOutputFile
	defer func() { tcgEnrollmentID, tcgActivatedSecret, tcgOutputFile = oldID, oldSecret, oldOutput }()
	tcgEnrollmentID, tcgOutputFile = "enrollment-1", ""

	t.Run("missing secret file", func(t *testing.T) {
		cfg, _ := setupCATest(t, newMockCAClient(), "text")
		tcgActivatedSecret = filepath.Join(tmpDir, "missing.bin")
		var buf bytes.Buffer
		assert.Equal(t, 1, captureExit(t, func() { completeEnrollment(cfg, NewPrinter("text", &buf)) }))
	})

	t.Run("api error", func(t *testing.T) {
		mc := newMockCAClient()
		mc.completeErr = errors.New("secret mismatch")
		cfg, _ := setupCATest(t, mc, "text")
		tcgActivatedSecret = secretFile
		var buf bytes.Buffer
		assert.Equal(t, 1, captureExit(t, func() { completeEnrollment(cfg, NewPrinter("text", &buf)) }))
	})
}

func TestEnrollDevice_JSONOutput_WithOutputDir(t *testing.T) {
	mc := newMockCAClient()
	mc.enrollResp = &transport.EnrollDeviceResponse{
		EnrollmentID:   "enrollment-1",
		CredentialBlob: []byte("blob"),
	}
	cfg, _ := setupCATest(t, mc, "json")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "packed.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("data"), 0644))
	outDir := filepath.Join(tmpDir, "out")

	oldCSR := tcgPackedCSR
	tcgPackedCSR = csrFile
	oldOutput := tcgOutputFile
	tcgOutputFile = outDir
	defer func() { tcgPackedCSR = oldCSR; tcgOutputFile = oldOutput }()

	var buf bytes.Buffer
	printer := NewPrinter("json", &buf)
	enrollDevice(cfg, printer)

	assert.Contains(t, buf.String(), "output_dir")
}

func TestEnrollDevice_MissingCSRFile(t *testing.T) {
	mc := newMockCAClient()
	cfg, _ := setupCATest(t, mc, "text")

	oldCSR := tcgPackedCSR
	tcgPackedCSR = "/nonexistent/packed.bin"
	defer func() { tcgPackedCSR = oldCSR }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		enrollDevice(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

func TestEnrollDevice_ClientError(t *testing.T) {
	cfg := NewConfig()
	cfg.OutputFormat = "text"
	cfg.ClientFactory = func(_ *Config) (client.Client, error) {
		return nil, errors.New("fail")
	}
	origConfig := globalConfig
	globalConfig = cfg
	defer func() { globalConfig = origConfig }()

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "packed.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("data"), 0644))
	oldCSR := tcgPackedCSR
	tcgPackedCSR = csrFile
	defer func() { tcgPackedCSR = oldCSR }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		enrollDevice(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

func TestEnrollDevice_ConnectError(t *testing.T) {
	mc := newMockCAClient()
	mc.connectErr = errors.New("connect fail")
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "packed.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("data"), 0644))
	oldCSR := tcgPackedCSR
	tcgPackedCSR = csrFile
	defer func() { tcgPackedCSR = oldCSR }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		enrollDevice(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

func TestEnrollDevice_APIError(t *testing.T) {
	mc := newMockCAClient()
	mc.enrollErr = errors.New("enroll error")
	cfg, _ := setupCATest(t, mc, "text")

	tmpDir := t.TempDir()
	csrFile := filepath.Join(tmpDir, "packed.bin")
	require.NoError(t, os.WriteFile(csrFile, []byte("data"), 0644))
	oldCSR := tcgPackedCSR
	tcgPackedCSR = csrFile
	defer func() { tcgPackedCSR = oldCSR }()

	var buf bytes.Buffer
	printer := NewPrinter("text", &buf)
	exitCode := captureExit(t, func() {
		enrollDevice(cfg, printer)
	})
	assert.Equal(t, 1, exitCode)
}

// =============================================================================
// writeEnrollmentOutput tests
// =============================================================================

func TestWriteEnrollmentOutput_Success(t *testing.T) {
	tmpDir := t.TempDir()
	outDir := filepath.Join(tmpDir, "enrollment")

	resp := &transport.EnrollDeviceResponse{
		EnrollmentID:    "enrollment-1",
		CredentialBlob:  []byte("blob"),
		EncryptedSecret: []byte("secret"),
	}

	err := writeEnrollmentOutput(outDir, resp)
	require.NoError(t, err)

	blob, err := os.ReadFile(filepath.Join(outDir, "credential_blob.bin"))
	require.NoError(t, err)
	assert.Equal(t, "blob", string(blob))

	secret, err := os.ReadFile(filepath.Join(outDir, "encrypted_secret.bin"))
	require.NoError(t, err)
	assert.Equal(t, "secret", string(secret))
}

func TestWriteEnrollmentOutput_NoBlob(t *testing.T) {
	tmpDir := t.TempDir()
	outDir := filepath.Join(tmpDir, "enrollment")

	resp := &transport.EnrollDeviceResponse{EnrollmentID: "enrollment-1"}

	err := writeEnrollmentOutput(outDir, resp)
	require.NoError(t, err)

	// Verify no blob/secret files
	_, err = os.Stat(filepath.Join(outDir, "credential_blob.bin"))
	assert.True(t, os.IsNotExist(err))
}

func TestWriteEnrollmentOutput_InvalidDirectory(t *testing.T) {
	resp := &transport.EnrollDeviceResponse{EnrollmentID: "enrollment-1"}
	err := writeEnrollmentOutput("/proc/nonexistent/impossible", resp)
	assert.Error(t, err)
}
