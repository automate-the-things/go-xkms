//go:build integration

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

package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// TestSDKMultiProtocolRemoteCredentials checks that every remote protocol
// dials with TLS and the client certificate the environment names, and that
// the availability probe reaches a server which refuses a caller without one.
// It needs no server of its own, and the target integration-test-sdk-go-remote
// runs it beside the suite it guards.
func TestSDKMultiProtocolRemoteCredentials(t *testing.T) {
	files := writeTestCredential(t)
	t.Setenv(EnvTLSCA, files.ca)
	t.Setenv(EnvTLSCert, files.cert)
	t.Setenv(EnvTLSKey, files.key)

	for _, proto := range remoteProtocols() {
		t.Run(proto.Name(), func(t *testing.T) {
			cfg := proto.backendConfig()
			got := clientTLSFiles{ca: cfg.TLSCAFile, cert: cfg.TLSCertFile, key: cfg.TLSKeyFile}
			if !cfg.TLSEnabled || got != files {
				t.Errorf("%s dials with TLS %v and %+v, want TLS with %+v", proto.Name(), cfg.TLSEnabled, got, files)
			}
		})
	}

	t.Run("probe", func(t *testing.T) {
		serverTLS, err := transport.BuildTLSConfig(transport.TLSOptions{CAFile: files.ca, CertFile: files.cert, KeyFile: files.key})
		if err != nil {
			t.Fatal(err)
		}
		serverTLS.ClientCAs = serverTLS.RootCAs
		serverTLS.ClientAuth = tls.RequireAndVerifyClientCert
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv.TLS = serverTLS
		srv.StartTLS()
		defer srv.Close()

		if !isRESTServerAvailable(srv.URL, files) {
			t.Error("the probe does not reach a server that asks for the client certificate")
		}
		if isRESTServerAvailable(srv.URL, clientTLSFiles{ca: files.ca}) {
			t.Error("the server answered a caller without a client certificate, so the case above proves nothing")
		}
	})
}

// writeTestCredential writes one self-signed certificate, good as CA, server
// and client certificate for 127.0.0.1, and its key.
func writeTestCredential(t *testing.T) clientTLSFiles {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "remote-credentials-test"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	files := clientTLSFiles{
		ca:   filepath.Join(dir, "ca.pem"),
		cert: filepath.Join(dir, "client.pem"),
		key:  filepath.Join(dir, "client-key.pem"),
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	for path, content := range map[string][]byte{
		files.ca:   certPEM,
		files.cert: certPEM,
		files.key:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}
