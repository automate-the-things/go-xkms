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

// Package xkms provides a unified Go SDK for interacting with the go-xkms
// Key Management System. It supports multiple communication protocols and provides
// 100% coverage of the XKMSService API.
//
// # Supported Protocols
//
// The SDK supports the following communication protocols:
//
//   - Unix domain socket (default): gRPC over TLS, fastest for local communication
//   - gRPC: High-performance RPC with protocol buffers
//   - REST: HTTP/HTTPS for maximum compatibility
//   - QUIC: HTTP/3 over QUIC for modern networks
//   - MCP: JSON-RPC 2.0 over TCP (Model Context Protocol for AI agents)
//   - Embedded: Direct in-process calls (no network overhead)
//
// # Quick Start
//
// Create a client for xkmsd's Unix socket (gRPC over TLS):
//
//	client, err := xkms.NewFromURL("unix:///path/to/xkms.sock")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer client.Close()
//
//	if err := client.Connect(context.Background()); err != nil {
//	    log.Fatal(err)
//	}
//
//	// Generate a key
//	resp, err := client.GenerateKey(ctx, &xkms.GenerateKeyRequest{
//	    KeyID:     "my-key",
//	    Backend:   "software",
//	    KeyType:   "signing",
//	    Algorithm: "EC",
//	    Curve:     "P-256",
//	})
//
// # Protocol Selection
//
// To use a specific protocol:
//
//	// REST API
//	client, _ := xkms.New(&xkms.BackendConfig{
//	    Protocol: xkms.ProtocolREST,
//	    Address:  "https://localhost:8443",
//	})
//
//	// gRPC
//	client, _ := xkms.New(&xkms.BackendConfig{
//	    Protocol: xkms.ProtocolGRPC,
//	    Address:  "localhost:9443",
//	})
//
//	// QUIC
//	client, _ := xkms.New(&xkms.BackendConfig{
//	    Protocol: xkms.ProtocolQUIC,
//	    Address:  "localhost:8444",
//	})
//
//	// MCP (JSON-RPC)
//	client, _ := xkms.New(&xkms.BackendConfig{
//	    Protocol: xkms.ProtocolMCP,
//	    Address:  "localhost:9444",
//	})
//
// # URL-based Configuration
//
// You can also create clients from URLs:
//
//	client, _ := xkms.NewFromURL("https://localhost:8443")  // REST
//	client, _ := xkms.NewFromURL("grpc://localhost:9443")   // gRPC
//	client, _ := xkms.NewFromURL("quic://localhost:8444")   // QUIC
//	client, _ := xkms.NewFromURL("mcp://localhost:9444")    // MCP (JSON-RPC)
//	client, _ := xkms.NewFromURL("unix:///path/to/socket")  // Unix socket
//
// # Embedded Mode
//
// For in-process usage without network overhead:
//
//	service, err := xkms.NewEmbeddedService(xkms.EmbeddedServiceConfig{
//	    KeyDir: "/var/lib/my-app/keys",
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//	client, _ := xkms.NewEmbedded(service)
//
// No transport authenticates an in-process call, and the client carries no
// identity of its own, whether it comes from NewEmbedded or
// NewEmbeddedClient. Bind the caller's identity on the context of each call
// with WithIdentity of github.com/jeremyhahn/go-xkms/sdk/go/auth:
//
//	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
//	    Subject:  "my-app",
//	    TenantID: "tenant-1",
//	})
//	resp, err := client.GenerateKey(ctx, &xkms.GenerateKeyRequest{
//	    KeyID:     "my-key",
//	    Backend:   "software",
//	    KeyType:   "signing",
//	    Algorithm: "EC",
//	    Curve:     "P-256",
//	})
//
// A key, certificate or other tenant operation called without an identity is
// refused with ErrUnauthenticated of github.com/jeremyhahn/go-xkms/pkg/auth,
// which errors.Is matches. Set TenantID to the caller's tenant: an empty one
// is read as the system tenant, which is the platform scope.
//
// # Supported Backends
//
// The SDK supports all go-xkms backends:
//
//   - software: PKCS#8 file-based keys
//   - pkcs11: HSM/Smart card via PKCS#11
//   - tpm2: TPM 2.0 module
//   - awskms: AWS Key Management Service
//   - gcpkms: Google Cloud KMS
//   - azurekv: Azure Key Vault
//   - vault: HashiCorp Vault
//   - quantum: Post-quantum cryptography (ML-DSA, ML-KEM)
//   - threshold: Threshold cryptography
//   - frost: FROST threshold signatures (RFC 9591)
//
// # TLS Configuration
//
// For secure connections with TLS:
//
//	client, _ := xkms.New(&xkms.BackendConfig{
//	    Protocol:              xkms.ProtocolREST,
//	    Address:               "https://localhost:8443",
//	    TLSEnabled:            true,
//	    TLSCAFile:             "/path/to/ca.pem",
//	    TLSCertFile:           "/path/to/client.pem",  // mTLS
//	    TLSKeyFile:            "/path/to/client-key.pem",
//	})
//
// TLS material is applied in descending order of specificity, and the more
// specific setting always wins:
//
//  1. TLSConfig: a caller-built *tls.Config (for example hardware-backed mTLS).
//  2. TLSCertFile + TLSKeyFile: mTLS, optionally verified with TLSCAFile.
//  3. TLSCAFile: server verification against a private CA bundle.
//  4. TLSEnabled: server verification against the host system root pool.
//
// TLSEnabled alone is sufficient for a server whose certificate chains to a
// public root; no CA bundle is required. The client never downgrades to
// plaintext when TLS is requested: half-configured client-certificate
// material (a certificate without its key, or the reverse) fails closed with
// ErrIncompleteTLSMaterial instead of connecting without the credential.
//
// The URL schemes https, grpcs, mcps, quic, and unix imply TLS; http, grpc,
// and mcp do not. xkmsd's unix socket is the qrdb node's TLS listener, so a
// client dialing it sets TLS and presents a client certificate or JWT.
//
// # Error Handling
//
// The SDK defines typed errors for common failure cases:
//
//   - ErrNotConnected: Client is not connected to server
//   - ErrConnectionFailed: Connection attempt failed
//   - ErrUnsupportedProtocol: Protocol not supported
//   - ErrNilService: Nil service passed to NewEmbedded
//   - ErrKeyNotFound: Requested key does not exist
//   - ErrCertificateNotFound: Requested certificate does not exist
//   - ErrBackendNotFound: Requested backend does not exist
//   - ErrIncompleteTLSMaterial: Half-configured TLS client certificate
package xkms
