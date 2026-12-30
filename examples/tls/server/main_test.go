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
	"strings"
	"testing"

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
}
