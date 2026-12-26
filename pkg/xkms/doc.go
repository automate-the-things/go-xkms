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

// Package xkms provides a unified interface for secure cryptographic key management
// across multiple backend implementations including software, hardware security modules
// (PKCS#11), Trusted Platform Modules (TPM 2.0), and cloud key services.
//
// # Overview
//
// The xkms package abstracts the complexity of different key storage mechanisms
// while maintaining consistent behavior and security guarantees. It supports RSA,
// ECDSA, and Ed25519 key algorithms with flexible configuration options.
//
// # Key Concepts
//
// Backend: The primary interface for all key operations. Implementations handle
// the details of interacting with specific key providers.
//
// OpaqueKey: A private key whose material is managed by a backend. Implements
// crypto.Signer, crypto.Decrypter, and crypto.PrivateKey interfaces.
//
// KeyProvider: The underlying storage mechanism. Can be file-based, hardware-backed,
// or TPM-based.
//
// KeyAttributes: Configuration describing a key's algorithm, purpose, and storage
// parameters.
//
// # Supported Backends
//
// software: Keys held in the configured storage backend. Suitable for
// development and scenarios where hardware security isn't required.
//
// pkcs11: Hardware-backed keys in HSMs, smart cards, or USB tokens. Provides
// hardware-level security with the private key never leaving the device.
//
// tpm2: Keys stored in a Trusted Platform Module (TPM 2.0). Provides
// hardware-based security and attestation capabilities.
//
// awskms, azurekv, gcpkms, vault: Keys held by AWS KMS, Azure Key Vault, Google
// Cloud KMS, or HashiCorp Vault.
//
// phone: Keys held in the hardware-backed keystore of a paired phone.
//
// imxedgelock: Keys held in the EdgeLock secure enclave of an i.MX processor.
//
// # Basic Usage
//
// Create a xkms backend and generate a key:
//
//	keyStorage, err := file.New("/var/lib/keystore/keys")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	certStorage, err := file.New("/var/lib/keystore/certs")
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	provider, err := software.NewBackend(&software.Config{KeyStorage: keyStorage})
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	store, err := xkms.New(&xkms.BackendConfig{
//	    Backend:     provider,
//	    CertStorage: certStorage,
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer store.Close()
//
//	attrs := &types.KeyAttributes{
//	    CN:                 "my-signing-key",
//	    KeyAlgorithm:       x509.RSA,
//	    SignatureAlgorithm: x509.SHA256WithRSA,
//	    RSAAttributes:      &types.RSAAttributes{KeySize: 2048},
//	    KeyType:            types.KeyTypeSigning,
//	    StoreType:          types.StoreSoftware,
//	    Hash:               crypto.SHA256,
//	}
//
//	if _, err := store.GenerateRSA(ctx, attrs); err != nil {
//	    log.Fatal(err)
//	}
//
// Sign data with a key:
//
//	signer, err := store.Signer(ctx, attrs)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	data := []byte("message to sign")
//	hashed := sha256.Sum256(data)
//	signature, err := signer.Sign(rand.Reader, hashed[:], crypto.SHA256)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
// Verify a signature:
//
//	pub := signer.Public().(*rsa.PublicKey)
//	err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, hashed[:], signature)
//	if err != nil {
//	    log.Fatal("signature verification failed:", err)
//	}
//
// # Security Considerations
//
// Password Protection: Keys can be protected with passwords. Use strong passwords
// and consider using a secure password manager or vault.
//
// Key Rotation: Regularly rotate keys to minimize exposure from potential compromise.
//
// Hardware Backing: Use the pkcs11 or tpm2 backend for production systems requiring
// higher security assurances.
//
// Access Control: Implement appropriate file system permissions for the storage of
// the software backend and use PIN policies for the pkcs11 and tpm2 backends.
//
// # Thread Safety
//
// Backend implementations are expected to be safe for concurrent use. However,
// individual OpaqueKey instances are not guaranteed to be thread-safe and should
// not be used concurrently without external synchronization.
//
// # Error Handling
//
// All errors returned by this package can be compared using errors.Is() and errors.As().
// Check for specific error conditions using the package-level error variables:
//
//	if errors.Is(err, xkms.ErrKeyNotFound) {
//	    // Handle missing key
//	}
//
// # Performance
//
// Performance varies significantly by backend:
//
// software: Fast for generation and signing. Limited by storage I/O.
//
// pkcs11: Slower than software but provides hardware security. Speed depends
// on the HSM/token implementation.
//
// tpm2: Generally slower than software but provides attestation and platform
// binding. Speed varies by TPM version and implementation.
//
// For high-throughput scenarios, consider:
//   - Caching OpaqueKey instances
//   - Using connection pooling for PKCS#11
//   - Pre-generating keys during initialization
//
// # Testing
//
// For testing, use the software backend with in-memory storage:
//
//	provider, _ := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
//	store, _ := xkms.New(&xkms.BackendConfig{
//	    Backend:     provider,
//	    CertStorage: storage.NewMemory(),
//	})
//	defer store.Close()
package xkms
