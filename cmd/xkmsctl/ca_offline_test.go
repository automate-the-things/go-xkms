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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// captureCAStdout runs fn with os.Stdout redirected and returns what it
// printed.
func captureCAStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = w
	fn()
	require.NoError(t, w.Close())
	os.Stdout = old
	var buf bytes.Buffer
	_, err = buf.ReadFrom(r)
	require.NoError(t, err)
	return buf.String()
}

func offlineRequestsResp() *transport.OfflineSigningRequestsResponse {
	return &transport.OfflineSigningRequestsResponse{
		Requests: []transport.OfflineSigningRequest{{
			CommonName: "Example Intermediate/CA",
			CSRPEM:     []byte("-----BEGIN CERTIFICATE REQUEST-----\ncsr\n-----END CERTIFICATE REQUEST-----\n"),
		}},
		Awaiting: []string{"Example Intermediate/CA"},
	}
}

func TestCARequests_TextPrintsEachRequest(t *testing.T) {
	mc := newMockCAClient()
	mc.offlineResp = offlineRequestsResp()
	cfg, _ := setupCATest(t, mc, "text")

	out := captureCAStdout(t, func() { listOfflineSigningRequests(cfg, NewPrinter(cfg.OutputFormat, os.Stdout)) })
	assert.Contains(t, out, "# Example Intermediate/CA")
	assert.Contains(t, out, "BEGIN CERTIFICATE REQUEST")
}

func TestCARequests_NoneWaiting(t *testing.T) {
	mc := newMockCAClient()
	mc.offlineResp = &transport.OfflineSigningRequestsResponse{Requests: []transport.OfflineSigningRequest{}, Awaiting: []string{}}
	cfg, _ := setupCATest(t, mc, "text")

	out := captureCAStdout(t, func() { listOfflineSigningRequests(cfg, NewPrinter(cfg.OutputFormat, os.Stdout)) })
	assert.Contains(t, out, "No CA identity waits")
}

func TestCARequests_JSON(t *testing.T) {
	mc := newMockCAClient()
	mc.offlineResp = offlineRequestsResp()
	cfg, _ := setupCATest(t, mc, "json")

	out := captureCAStdout(t, func() { listOfflineSigningRequests(cfg, NewPrinter(cfg.OutputFormat, os.Stdout)) })
	var got transport.OfflineSigningRequestsResponse
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.Equal(t, *mc.offlineResp, got)
}

func TestCARequests_APIError(t *testing.T) {
	mc := newMockCAClient()
	mc.offlineErr = errors.New("not an offline root")
	cfg, _ := setupCATest(t, mc, "text")

	exitCode := captureExit(t, func() { listOfflineSigningRequests(cfg, NewPrinter(cfg.OutputFormat, os.Stdout)) })
	assert.Equal(t, 1, exitCode)
}

func TestCAImport_SendsTheFileAndReportsWhatWaits(t *testing.T) {
	mc := newMockCAClient()
	mc.importResp = &transport.ImportIssuedCAResponse{CommonName: "intermediate", Awaiting: []string{"endorsement"}}
	cfg, _ := setupCATest(t, mc, "text")
	certFile := filepath.Join(t.TempDir(), "intermediate.pem")
	require.NoError(t, os.WriteFile(certFile, []byte("cert"), 0o600))
	caImportFile = certFile
	t.Cleanup(func() { caImportFile = "" })

	out := captureCAStdout(t, func() { importIssuedCA(cfg, NewPrinter(cfg.OutputFormat, os.Stdout)) })
	assert.Equal(t, []byte("cert"), mc.gotImportCert)
	assert.Contains(t, out, "Imported the CA certificate of intermediate")
	assert.Contains(t, out, "Still waiting: endorsement")
}

func TestCAImport_LastImportSaysReady(t *testing.T) {
	mc := newMockCAClient()
	mc.importResp = &transport.ImportIssuedCAResponse{CommonName: "intermediate", Awaiting: []string{}}
	cfg, _ := setupCATest(t, mc, "text")
	certFile := filepath.Join(t.TempDir(), "intermediate.pem")
	require.NoError(t, os.WriteFile(certFile, []byte("cert"), 0o600))
	caImportFile = certFile
	t.Cleanup(func() { caImportFile = "" })

	out := captureCAStdout(t, func() { importIssuedCA(cfg, NewPrinter(cfg.OutputFormat, os.Stdout)) })
	assert.Contains(t, out, "The CA is ready.")
}

func TestCAImport_MissingFileAndRefusalExit(t *testing.T) {
	mc := newMockCAClient()
	cfg, _ := setupCATest(t, mc, "text")
	caImportFile = filepath.Join(t.TempDir(), "missing.pem")
	t.Cleanup(func() { caImportFile = "" })
	assert.Equal(t, 1, captureExit(t, func() { importIssuedCA(cfg, NewPrinter(cfg.OutputFormat, os.Stdout)) }))
	assert.Nil(t, mc.gotImportCert)

	certFile := filepath.Join(t.TempDir(), "other.pem")
	require.NoError(t, os.WriteFile(certFile, []byte("cert"), 0o600))
	caImportFile = certFile
	mc.importErr = errors.New("refused")
	assert.Equal(t, 1, captureExit(t, func() { importIssuedCA(cfg, NewPrinter(cfg.OutputFormat, os.Stdout)) }))
}

func TestCACommands_Registered(t *testing.T) {
	var names []string
	for _, c := range caCmd.Commands() {
		names = append(names, c.Name())
	}
	assert.Contains(t, names, "requests")
	assert.Contains(t, names, "import")
	assert.NotNil(t, caImportCmd.Flags().Lookup("cert"))
	// The requests are printed (text or JSON); the command writes no files.
	assert.Nil(t, caRequestsCmd.Flags().Lookup("output-dir"))
}
