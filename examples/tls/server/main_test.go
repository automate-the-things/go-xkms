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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/storage/file"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newTestKeystore returns a keystore that keeps its keys and certificates in
// the test's own temporary directory.
func newTestKeystore(t *testing.T) xkms.Backend {
	t.Helper()

	storage, err := file.New(t.TempDir())
	if err != nil {
		t.Fatalf("create storage: %v", err)
	}
	keys, err := newKeyBackend(storage)
	if err != nil {
		t.Fatalf("create PKCS#8 backend: %v", err)
	}
	t.Cleanup(func() { _ = keys.Close() })

	ks, err := xkms.New(&xkms.BackendConfig{Backend: keys, CertStorage: storage})
	if err != nil {
		t.Fatalf("create keystore: %v", err)
	}
	t.Cleanup(func() { _ = ks.Close() })
	return ks
}

// TestCreateCAAndServerCertificate proves the CA signs a server certificate
// that verifies for localhost.
func TestCreateCAAndServerCertificate(t *testing.T) {
	ks := newTestKeystore(t)

	caCert, caKey, err := createCA(ks)
	if err != nil {
		t.Fatalf("createCA: %v", err)
	}
	serverCert, err := createServerCertificate(ks, caCert, caKey)
	if err != nil {
		t.Fatalf("createServerCertificate: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := serverCert.Verify(x509.VerifyOptions{DNSName: "localhost", Roots: roots}); err != nil {
		t.Errorf("server certificate does not verify: %v", err)
	}
}

// TestPrintTLSConfig_MinimumVersion proves the printed minimum version is the
// one the server's configuration sets.
func TestPrintTLSConfig_MinimumVersion(t *testing.T) {
	config := newTLSConfig(tls.Certificate{})
	if config.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %s, want TLS 1.3", tls.VersionName(config.MinVersion))
	}

	var printed strings.Builder
	printTLSConfig(&printed, config)
	if want := "Minimum TLS version: TLS 1.3\n"; !strings.Contains(printed.String(), want) {
		t.Errorf("output does not contain %q:\n%s", want, printed.String())
	}
	if want := "Cipher suites: chosen by Go"; !strings.Contains(printed.String(), want) {
		t.Errorf("output does not contain %q:\n%s", want, printed.String())
	}
}

// startRun runs the example on a free port, with its keys under the test's own
// temporary directory. It returns the server's URL, the key directory and the
// channel that gets the result of run.
func startRun(t *testing.T) (url, keyDir string, result <-chan error) {
	t.Helper()

	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- run(listener) }()
	return "https://" + listener.Addr().String(), filepath.Join(tmp, "keystore-tls-server"), done
}

// TestRun_InterruptRemovesKeys proves the server answers with its certificate,
// and that an interrupt stops it normally and removes its key directory.
func TestRun_InterruptRemovesKeys(t *testing.T) {
	url, keyDir, result := startRun(t)

	// The server's CA is only in its keystore, so the client reads the
	// certificate without verifying it, like the curl -k the example prints.
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}},
		Timeout:   30 * time.Second,
	}
	defer client.CloseIdleConnections()

	// The listener queues the request until the server is ready for it.
	resp, err := client.Get(url + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "OK\n" {
		t.Errorf("GET /health = %s %q, want 200 and OK", resp.Status, body)
	}
	if got := resp.TLS.PeerCertificates[0].Subject.CommonName; got != "localhost" {
		t.Errorf("server certificate is for %q, want localhost", got)
	}
	if _, err := os.Stat(keyDir); err != nil {
		t.Fatalf("key directory while the server runs: %v", err)
	}

	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("find own process: %v", err)
	}
	if err := self.Signal(os.Interrupt); err != nil {
		t.Fatalf("interrupt: %v", err)
	}

	select {
	case err := <-result:
		if err != nil {
			t.Errorf("run = %v, want nil after an interrupt", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("run did not end after an interrupt")
	}
	if _, err := os.Stat(keyDir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("key directory after the interrupt: got error %v, want %v", err, fs.ErrNotExist)
	}
}

// TestRun_ServeErrorRemovesKeys proves a server that cannot serve returns its
// error and removes its key directory.
func TestRun_ServeErrorRemovesKeys(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	if err := run(listener); !errors.Is(err, net.ErrClosed) {
		t.Errorf("run = %v, want %v", err, net.ErrClosed)
	}
	left, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatalf("read temporary directory: %v", err)
	}
	if len(left) != 0 {
		t.Errorf("run left %s behind", left[0].Name())
	}
}
