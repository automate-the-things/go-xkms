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

// Package grpc provides a gRPC server implementation for the go-xkms library.
//
// The gRPC server exposes key management and cryptographic operations through
// a standardized API defined in the xkms.proto file. It supports multiple
// backend providers including software keystores (PKCS#8), hardware security
// modules (PKCS#11), TPM 2.0, and cloud KMS services (AWS, GCP, Azure, Vault).
//
// Features:
//   - Health checking and backend discovery
//   - Key generation for RSA, ECDSA, and Ed25519 algorithms
//   - Key listing and retrieval with pagination
//   - Signing and verification operations
//   - Key deletion with proper error handling
//   - Request logging and panic recovery interceptors
//   - Proper gRPC error codes (InvalidArgument, NotFound, Internal, etc.)
//
// Example usage:
//
//	// Open the key and certificate storage
//	keyStorage, err := file.New("/var/lib/keys")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	certStorage, err := file.New("/var/lib/certs")
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// Create a PKCS#8 backend and the service that serves it
//	provider, err := pkcs8.NewBackend(&pkcs8.Config{KeyStorage: keyStorage})
//	if err != nil {
//	    log.Fatal(err)
//	}
//	backend, err := xkms.New(&xkms.BackendConfig{
//	    Backend:     provider,
//	    CertStorage: certStorage,
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//	service, err := xkms.NewService(&xkms.ServiceConfig{
//	    Backends:       map[string]xkms.Backend{"pkcs8": backend},
//	    DefaultBackend: "pkcs8",
//	    KeyUseAudit:    auditLogger, // without it every key use is refused
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// Create the gRPC server. The authenticator is mandatory.
//	server, err := grpc.NewServer(&grpc.ServerConfig{
//	    Port:           port,
//	    TLSConfig:      tlsConfig, // verifies client certificates
//	    Authenticator:  auth.NewMTLSAuthenticator(&auth.MTLSConfig{}),
//	    XKMSService:    service,
//	    EnableLogging:  true,
//	    EnableRecovery: true,
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// Start server (blocks until stopped)
//	if err := server.Start(); err != nil {
//	    log.Fatal(err)
//	}
//
// The server listens on the configured port and handles all KeystoreService
// RPC methods defined in the proto file; port 0 selects an ephemeral port,
// which Server.Port reports. All operations are validated and proper error
// codes are returned for invalid requests.
package grpc
