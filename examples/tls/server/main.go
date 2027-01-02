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

// Package main demonstrates creating a TLS server using the xkms.
package main

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/pkcs8"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/file"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// errKeyCannotSign is returned when the keystore gives back a key that is not a
// crypto.Signer, so it has no public key to put in a certificate.
var errKeyCannotSign = errors.New("key is not a crypto.Signer")

// shutdownTimeout is how long the server waits for open requests when it stops.
const shutdownTimeout = 10 * time.Second

func main() {
	listener, err := net.Listen("tcp", "localhost:8443")
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}
	if err := run(listener); err != nil {
		log.Fatal(err)
	}
}

// run creates the server's keys and certificates and serves HTTPS on the
// listener until the process is interrupted. It returns its errors instead of
// ending the process, so that its deferred calls always remove the keys.
func run(listener net.Listener) error {
	defer func() { _ = listener.Close() }()

	// Stop on Ctrl+C or a termination request
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Create a temporary directory
	tmpDir := filepath.Join(os.TempDir(), "keystore-tls-server")
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// Initialize storage backend
	store, err := file.New(tmpDir)
	if err != nil {
		return fmt.Errorf("failed to create storage: %w", err)
	}

	// Create PKCS#8 backend
	pkcs8Backend, err := newKeyBackend(store)
	if err != nil {
		return fmt.Errorf("failed to create PKCS#8 backend: %w", err)
	}
	defer func() { _ = pkcs8Backend.Close() }()

	// Create keystore instance
	ks, err := xkms.New(&xkms.BackendConfig{
		Backend:     pkcs8Backend,
		CertStorage: store,
	})
	if err != nil {
		return fmt.Errorf("failed to create keystore: %w", err)
	}
	defer func() { _ = ks.Close() }()

	fmt.Println("=== TLS Server Example ===")

	// Step 1: Create CA
	fmt.Println("1. Creating Certificate Authority...")
	caCert, caKey, err := createCA(ks)
	if err != nil {
		return err
	}
	fmt.Printf("   ✓ CA created\n\n")

	// Step 2: Create server certificate
	fmt.Println("2. Creating server certificate...")
	serverCert, err := createServerCertificate(ks, caCert, caKey)
	if err != nil {
		return err
	}
	fmt.Printf("   ✓ Server certificate created\n\n")

	// Step 3: Get TLS certificate from keystore
	fmt.Println("3. Loading TLS certificate from xkms...")
	tlsCert, err := ks.GetTLSCertificate(context.Background(), "localhost", &types.KeyAttributes{
		CN:           "localhost",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	})
	if err != nil {
		return fmt.Errorf("failed to get TLS certificate: %w", err)
	}
	fmt.Printf("   ✓ TLS certificate loaded\n\n")

	// Step 4: Create TLS configuration
	fmt.Println("4. Configuring TLS server...")
	tlsConfig := newTLSConfig(tlsCert)

	fmt.Printf("   ✓ TLS configuration created\n")
	printTLSConfig(os.Stdout, tlsConfig)

	// Step 5: Setup HTTP handlers
	fmt.Println("5. Setting up HTTP handlers...")
	mux := http.NewServeMux()

	// Simple handler
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Explicit text/plain heads off Go's content-type sniffing: without
		// it, a client-chosen TLS ServerName (SNI, echoed below) that looks
		// like markup could otherwise be sniffed and rendered as HTML by a
		// browser (CWE-79).
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "Hello from TLS server!\n")
		_, _ = fmt.Fprintf(w, "TLS Version: %s\n", tlsVersionString(r.TLS.Version))
		_, _ = fmt.Fprintf(w, "Cipher Suite: %s\n", tls.CipherSuiteName(r.TLS.CipherSuite)) // #nosec G705 -- bounded to the server's configured suite list above; text/plain response
		_, _ = fmt.Fprintf(w, "Server Name: %s\n", r.TLS.ServerName)                        // #nosec G705 -- text/plain response set above; SNI cannot be sniffed as HTML
	})

	// Health check endpoint
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "OK\n")
	})

	// Certificate info endpoint
	mux.HandleFunc("/cert-info", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "Server Certificate Information:\n")
		_, _ = fmt.Fprintf(w, "  Subject: %s\n", serverCert.Subject.CommonName)
		_, _ = fmt.Fprintf(w, "  Issuer: %s\n", serverCert.Issuer.CommonName)
		_, _ = fmt.Fprintf(w, "  Valid From: %s\n", serverCert.NotBefore.Format(time.RFC3339))
		_, _ = fmt.Fprintf(w, "  Valid Until: %s\n", serverCert.NotAfter.Format(time.RFC3339))
		_, _ = fmt.Fprintf(w, "  Serial Number: %s\n", serverCert.SerialNumber.String())
	})

	fmt.Printf("   ✓ HTTP handlers configured\n\n")

	// Step 6: Create HTTPS server
	fmt.Println("6. Starting HTTPS server...")
	server := &http.Server{
		Handler:      mux,
		TLSConfig:    tlsConfig,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return fmt.Errorf("failed to read the server's port: %w", err)
	}
	url := "https://localhost:" + port

	fmt.Println("\n=== Server Information ===")
	fmt.Printf("Server listening on: %s\n", url)
	fmt.Printf("Available endpoints:\n")
	fmt.Printf("  - %s/\n", url)
	fmt.Printf("  - %s/health\n", url)
	fmt.Printf("  - %s/cert-info\n", url)
	fmt.Println("\nTo test the server (in another terminal):")
	fmt.Printf("  curl -k %s/\n", url)
	fmt.Printf("  curl -k %s/cert-info\n", url)
	fmt.Println("\nPress Ctrl+C to stop the server")
	fmt.Println()

	// Start server
	served := make(chan error, 1)
	go func() { served <- server.ServeTLS(listener, "", "") }()

	select {
	case err := <-served:
		return fmt.Errorf("server failed: %w", err)
	case <-ctx.Done():
	}

	// Step 7: Stop the server. From here on a second Ctrl+C ends the process
	// at once.
	stop()
	fmt.Println("7. Stopping HTTPS server...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("failed to stop the server: %w", err)
	}
	fmt.Println("   ✓ Server stopped")
	return nil
}

// newKeyBackend creates the PKCS#8 backend that keeps the example's keys. The
// backend refuses to store a key without a password unless it is told to; this
// example's keys are for demonstration only. Give each key a password
// (KeyAttributes.Password) in production.
func newKeyBackend(keys storage.Backend) (types.KeyProvider, error) {
	return pkcs8.NewBackend(&pkcs8.Config{
		KeyStorage:         keys,
		AllowPlaintextKeys: true,
	})
}

// newTLSConfig creates the server's TLS configuration.
func newTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		// Go ignores this list for TLS 1.3 and chooses the suites itself. It
		// only takes effect if you lower MinVersion to TLS 1.2.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
}

// printTLSConfig prints the settings of the server's TLS configuration.
func printTLSConfig(w io.Writer, config *tls.Config) {
	_, _ = fmt.Fprintf(w, "     Minimum TLS version: %s\n", tlsVersionString(config.MinVersion))
	_, _ = fmt.Fprintf(w, "     Cipher suites: chosen by Go (TLS 1.3 ignores a configured list)\n\n")
}

// createCA creates a Certificate Authority
func createCA(ks xkms.Backend) (*x509.Certificate, crypto.Signer, error) {
	keyAttrs := &types.KeyAttributes{
		CN:           "Example Root CA",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P384(),
		},
	}

	caPrivKey, err := ks.GenerateECDSA(context.Background(), keyAttrs)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate CA key: %w", err)
	}
	signer, ok := caPrivKey.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %T", errKeyCannotSign, caPrivKey)
	}

	serialNumber, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	notBefore := time.Now()
	notAfter := notBefore.Add(10 * 365 * 24 * time.Hour)

	caCertTemplate := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "Example Root CA",
			Organization: []string{"Example Organization"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caCertBytes, err := x509.CreateCertificate(
		rand.Reader,
		caCertTemplate,
		caCertTemplate,
		signer.Public(),
		signer,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create CA certificate: %w", err)
	}

	caCert, _ := x509.ParseCertificate(caCertBytes)
	// #nosec G104 - Example code, error handling omitted for clarity
	_ = ks.SaveCert(context.Background(), keyAttrs.CN, caCert)

	return caCert, signer, nil
}

// createServerCertificate creates a server certificate
func createServerCertificate(ks xkms.Backend, caCert *x509.Certificate, caPrivKey crypto.Signer) (*x509.Certificate, error) {
	serverKeyAttrs := &types.KeyAttributes{
		CN:           "localhost",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	serverPrivKey, err := ks.GenerateECDSA(context.Background(), serverKeyAttrs)
	if err != nil {
		return nil, fmt.Errorf("failed to generate server key: %w", err)
	}
	signer, ok := serverPrivKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: %T", errKeyCannotSign, serverPrivKey)
	}

	serialNumber, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	notBefore := time.Now()
	notAfter := notBefore.Add(365 * 24 * time.Hour)

	serverCertTemplate := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "localhost",
			Organization: []string{"Example Organization"},
		},
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"},
	}

	serverCertBytes, err := x509.CreateCertificate(
		rand.Reader,
		serverCertTemplate,
		caCert,
		signer.Public(),
		caPrivKey,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create server certificate: %w", err)
	}

	serverCert, _ := x509.ParseCertificate(serverCertBytes)
	// #nosec G104 - Example code, error handling omitted for clarity
	_ = ks.SaveCert(context.Background(), "localhost", serverCert)

	return serverCert, nil
}

// tlsVersionString converts TLS version to string
func tlsVersionString(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("Unknown (0x%04x)", version)
	}
}
