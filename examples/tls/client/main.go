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

// Package main demonstrates creating a TLS client using the xkms.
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
	"path/filepath"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/pkcs8"
	"github.com/jeremyhahn/go-xkms/pkg/storage/file"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func main() {
	// Create a temporary directory
	tmpDir := filepath.Join(os.TempDir(), "keystore-tls-client")
	defer func() { _ = os.RemoveAll(tmpDir) }()

	// Initialize storage backend
	storage, err := file.New(tmpDir)
	if err != nil {
		log.Fatalf("Failed to create storage: %v", err)
	}

	// Create PKCS#8 backend. The backend refuses to store a key without a
	// password unless it is told to; this example's keys are for demonstration
	// only. Give each key a password (KeyAttributes.Password) in production.
	pkcs8Backend, err := pkcs8.NewBackend(&pkcs8.Config{
		KeyStorage:         storage,
		AllowPlaintextKeys: true,
	})
	if err != nil {
		log.Fatalf("Failed to create PKCS#8 backend: %v", err)
	}
	defer func() { _ = pkcs8Backend.Close() }()

	// Create keystore instance
	ks, err := xkms.New(&xkms.BackendConfig{
		Backend:     pkcs8Backend,
		CertStorage: storage,
	})
	if err != nil {
		log.Fatalf("Failed to create keystore: %v", err)
	}
	defer func() { _ = ks.Close() }()

	fmt.Println("=== TLS Client Example ===")

	// Step 1: Create CA (shared with server)
	fmt.Println("1. Creating Certificate Authority...")
	caCert, caKey := createCA(ks)
	fmt.Printf("   ✓ CA created\n\n")

	// Step 2: Create client certificate
	fmt.Println("2. Creating client certificate...")
	clientCert := createClientCertificate(ks, caCert, caKey)
	fmt.Printf("   ✓ Client certificate created\n\n")

	// Step 3: Get TLS certificate from keystore
	fmt.Println("3. Loading TLS certificate from xkms...")
	tlsCert, err := ks.GetTLSCertificate(context.Background(), "client@example.com", &types.KeyAttributes{
		CN:           "client@example.com",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	})
	if err != nil {
		log.Fatalf("Failed to get TLS certificate: %v", err)
	}
	fmt.Printf("   ✓ TLS certificate loaded\n\n")

	// Step 4: Create root CA pool
	fmt.Println("4. Creating trusted CA pool...")
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(caCert)
	fmt.Printf("   ✓ CA pool created with root certificate\n\n")

	// Step 5: Create TLS configuration
	fmt.Println("5. Configuring TLS client...")
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		RootCAs:      rootCAs,
		// Go chooses the TLS 1.3 cipher suites itself: it ignores
		// CipherSuites for this version
		MinVersion: tls.VersionTLS13,
	}
	fmt.Printf("   ✓ TLS configuration created\n\n")

	// Step 6: Create HTTP client
	fmt.Println("6. Creating HTTPS client...")
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
		Timeout: 10 * time.Second,
	}
	fmt.Printf("   ✓ HTTPS client created\n\n")

	// Step 7: Start a server to talk to. It runs in this process, on a free
	// port, and accepts only clients with a certificate of the CA.
	fmt.Println("7. Starting a local HTTPS server that requires a client certificate...")
	serverURL, stopServer := startServer(ks, caCert, caKey)
	defer stopServer()
	fmt.Printf("   ✓ Server listening on: %s\n\n", serverURL)

	// Step 8: Make requests to demonstrate different scenarios
	fmt.Println("=== Making Test Requests ===")

	// Example 1: Simple GET request
	fmt.Println("1. Making GET request...")
	demoRequest(client, http.MethodGet, serverURL, "")

	// Example 2: POST request with data. The client presents its certificate
	// in the same way.
	fmt.Println("\n2. Making POST request...")
	demoRequest(client, http.MethodPost, serverURL, "data from the client")

	// Example 3: Display the client's TLS configuration
	fmt.Println("\n3. Displaying TLS configuration...")
	displayConnectionInfo(tlsConfig, clientCert)

	// Example 4: Demonstrate certificate verification
	fmt.Println("\n4. Demonstrating certificate verification...")
	demonstrateCertVerification(clientCert, caCert)

	fmt.Println("\n✓ TLS client examples completed successfully!")
	fmt.Printf("\nThe client files were stored in %s, which this example removes when it ends\n", tmpDir)
}

// createCA creates a Certificate Authority
func createCA(ks xkms.Backend) (*x509.Certificate, crypto.Signer) {
	keyAttrs := &types.KeyAttributes{
		CN:           "Example Root CA",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P384(),
		},
	}

	_, err := ks.GenerateECDSA(context.Background(), keyAttrs)
	if err != nil {
		log.Fatalf("Failed to generate CA key: %v", err)
	}

	// Get signer for the CA key
	caSigner, err := ks.Signer(context.Background(), keyAttrs)
	if err != nil {
		log.Fatalf("Failed to get CA signer: %v", err)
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
		caSigner.Public(),
		caSigner,
	)
	if err != nil {
		log.Fatalf("Failed to create CA certificate: %v", err)
	}

	caCert, _ := x509.ParseCertificate(caCertBytes)
	// #nosec G104 - Example code, error handling omitted for clarity
	_ = ks.SaveCert(context.Background(), keyAttrs.CN, caCert)

	return caCert, caSigner
}

// createClientCertificate creates a client certificate
func createClientCertificate(ks xkms.Backend, caCert *x509.Certificate, caSigner crypto.Signer) *x509.Certificate {
	clientKeyAttrs := &types.KeyAttributes{
		CN:           "client@example.com",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	_, err := ks.GenerateECDSA(context.Background(), clientKeyAttrs)
	if err != nil {
		log.Fatalf("Failed to generate client key: %v", err)
	}

	// Get signer for the client key
	clientSigner, err := ks.Signer(context.Background(), clientKeyAttrs)
	if err != nil {
		log.Fatalf("Failed to get client signer: %v", err)
	}

	serialNumber, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	notBefore := time.Now()
	notAfter := notBefore.Add(365 * 24 * time.Hour)

	clientCertTemplate := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "client@example.com",
			Organization: []string{"Example Organization"},
		},
		NotBefore:      notBefore,
		NotAfter:       notAfter,
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		EmailAddresses: []string{"client@example.com"},
	}

	clientCertBytes, err := x509.CreateCertificate(
		rand.Reader,
		clientCertTemplate,
		caCert,
		clientSigner.Public(),
		caSigner,
	)
	if err != nil {
		log.Fatalf("Failed to create client certificate: %v", err)
	}

	clientCert, _ := x509.ParseCertificate(clientCertBytes)
	// #nosec G104 - Example code, error handling omitted for clarity
	_ = ks.SaveCert(context.Background(), "client@example.com", clientCert)

	return clientCert
}

// startServer starts an HTTPS server with a certificate of the CA. The server
// requires a client certificate of the same CA. startServer returns the URL of
// the server and the function that stops it.
func startServer(ks xkms.Backend, caCert *x509.Certificate, caSigner crypto.Signer) (string, func()) {
	serverKeyAttrs := &types.KeyAttributes{
		CN:           "localhost",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	_, err := ks.GenerateECDSA(context.Background(), serverKeyAttrs)
	if err != nil {
		log.Fatalf("Failed to generate server key: %v", err)
	}
	serverSigner, err := ks.Signer(context.Background(), serverKeyAttrs)
	if err != nil {
		log.Fatalf("Failed to get server signer: %v", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		log.Fatalf("Failed to generate serial number: %v", err)
	}
	notBefore := time.Now()
	serverCertBytes, err := x509.CreateCertificate(
		rand.Reader,
		&x509.Certificate{
			SerialNumber: serialNumber,
			Subject:      pkix.Name{CommonName: "localhost"},
			NotBefore:    notBefore,
			NotAfter:     notBefore.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		},
		caCert,
		serverSigner.Public(),
		caSigner,
	)
	if err != nil {
		log.Fatalf("Failed to create server certificate: %v", err)
	}

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(caCert)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{serverCertBytes},
			PrivateKey:  serverSigner,
		}},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientCAs,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}

	server := &http.Server{
		// A request only gets here with a verified client certificate
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "client certificate accepted")
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			log.Printf("Server failed: %v", err)
		}
	}()

	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("Failed to stop the server: %v", err)
		}
	}
	return "https://" + listener.Addr().String(), stop
}

// demoRequest makes a demo request and displays the response
func demoRequest(client *http.Client, method, url, data string) {
	req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(data))
	if err != nil {
		log.Fatalf("Failed to create request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("%s request failed: %v", method, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatalf("Failed to read response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("%s request failed: %s", method, resp.Status)
	}
	fmt.Printf("   ✓ %s request succeeded: %s\n", method, resp.Status)
	fmt.Printf("   Body: %s\n", body)

	if resp.TLS != nil {
		fmt.Printf("   TLS Version: %s\n", tlsVersionString(resp.TLS.Version))
		fmt.Printf("   Cipher Suite: %s\n", tls.CipherSuiteName(resp.TLS.CipherSuite))
	}
}

// displayConnectionInfo displays TLS connection information
func displayConnectionInfo(config *tls.Config, cert *x509.Certificate) {
	fmt.Println("   TLS Configuration:")
	fmt.Printf("     Minimum TLS Version: %s\n", tlsVersionString(config.MinVersion))
	fmt.Printf("     Client Certificates: %d loaded\n", len(config.Certificates))

	fmt.Println("\n   Client Certificate:")
	fmt.Printf("     Subject: %s\n", cert.Subject.CommonName)
	fmt.Printf("     Issuer: %s\n", cert.Issuer.CommonName)
	fmt.Printf("     Valid From: %s\n", cert.NotBefore.Format(time.RFC3339))
	fmt.Printf("     Valid Until: %s\n", cert.NotAfter.Format(time.RFC3339))
	fmt.Printf("     Extended Key Usage: %v\n", cert.ExtKeyUsage)
}

// demonstrateCertVerification demonstrates certificate verification
func demonstrateCertVerification(cert, caCert *x509.Certificate) {
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	opts := x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	chains, err := cert.Verify(opts)
	if err != nil {
		log.Fatalf("Certificate verification failed: %v", err)
	}

	fmt.Printf("   ✓ Certificate verified successfully\n")
	fmt.Printf("     Verified %d chain(s)\n", len(chains))
	for i, chain := range chains {
		fmt.Printf("     Chain %d length: %d certificates\n", i+1, len(chain))
	}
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
