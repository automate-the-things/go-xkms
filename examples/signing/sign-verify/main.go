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

// Package main demonstrates signing data and verifying signatures.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/pkcs8"
	"github.com/jeremyhahn/go-xkms/pkg/storage/file"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func main() {
	// Create a temporary directory for the xkms
	tmpDir := filepath.Join(os.TempDir(), "keystore-signing")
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

	fmt.Println("=== Sign and Verify Examples ===")

	// Data to sign
	message := []byte("Hello, go-xkms! This is a test message for signing.")
	fmt.Printf("Message to sign: %s\n\n", message)

	// Example 1: RSA Signing and Verification
	fmt.Println("1. RSA-2048 Signing...")
	rsaAttrs := &types.KeyAttributes{
		CN:           "rsa-signing-key",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.RSA,
		RSAAttributes: &types.RSAAttributes{
			KeySize: 2048,
		},
	}

	_, err = ks.GenerateRSA(context.Background(), rsaAttrs)
	if err != nil {
		log.Fatalf("Failed to generate RSA key: %v", err)
	}

	// Get signer
	rsaSigner, err := ks.Signer(context.Background(), rsaAttrs)
	if err != nil {
		log.Fatalf("Failed to get RSA signer: %v", err)
	}

	// Hash the message
	hash := sha256.Sum256(message)

	// Sign using crypto.Signer interface
	rsaSignature, err := rsaSigner.Sign(rand.Reader, hash[:], crypto.SHA256)
	if err != nil {
		log.Fatalf("Failed to sign with RSA: %v", err)
	}
	fmt.Printf("   ✓ RSA signature created (%d bytes)\n", len(rsaSignature))

	// Verify RSA signature
	rsaPubKey := rsaSigner.Public().(*rsa.PublicKey)
	err = rsa.VerifyPKCS1v15(rsaPubKey, crypto.SHA256, hash[:], rsaSignature)
	if err != nil {
		log.Fatalf("RSA signature verification failed: %v", err)
	}
	fmt.Printf("   ✓ RSA signature verified successfully\n\n")

	// Example 2: ECDSA Signing and Verification
	fmt.Println("2. ECDSA P-256 Signing...")
	ecdsaAttrs := &types.KeyAttributes{
		CN:           "ecdsa-signing-key",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	_, err = ks.GenerateECDSA(context.Background(), ecdsaAttrs)
	if err != nil {
		log.Fatalf("Failed to generate ECDSA key: %v", err)
	}

	// Get signer
	ecdsaSigner, err := ks.Signer(context.Background(), ecdsaAttrs)
	if err != nil {
		log.Fatalf("Failed to get ECDSA signer: %v", err)
	}

	// Sign using crypto.Signer interface
	ecdsaSignature, err := ecdsaSigner.Sign(rand.Reader, hash[:], crypto.SHA256)
	if err != nil {
		log.Fatalf("Failed to sign with ECDSA: %v", err)
	}
	fmt.Printf("   ✓ ECDSA signature created (%d bytes)\n", len(ecdsaSignature))

	// Verify ECDSA signature
	ecdsaPubKey := ecdsaSigner.Public().(*ecdsa.PublicKey)
	valid := ecdsa.VerifyASN1(ecdsaPubKey, hash[:], ecdsaSignature)
	if !valid {
		log.Fatal("ECDSA signature verification failed")
	}
	fmt.Printf("   ✓ ECDSA signature verified successfully\n\n")

	// Example 3: Ed25519 Signing and Verification
	fmt.Println("3. Ed25519 Signing...")
	ed25519Attrs := &types.KeyAttributes{
		CN:           "ed25519-signing-key",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.Ed25519,
	}

	_, err = ks.GenerateEd25519(context.Background(), ed25519Attrs)
	if err != nil {
		log.Fatalf("Failed to generate Ed25519 key: %v", err)
	}

	// Get signer
	ed25519Signer, err := ks.Signer(context.Background(), ed25519Attrs)
	if err != nil {
		log.Fatalf("Failed to get Ed25519 signer: %v", err)
	}

	// Sign using crypto.Signer interface
	// Note: Ed25519 doesn't require pre-hashing
	ed25519Signature, err := ed25519Signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		log.Fatalf("Failed to sign with Ed25519: %v", err)
	}
	fmt.Printf("   ✓ Ed25519 signature created (%d bytes)\n", len(ed25519Signature))

	// Verify Ed25519 signature
	ed25519PubKey := ed25519Signer.Public().(ed25519.PublicKey)
	valid = ed25519.Verify(ed25519PubKey, message, ed25519Signature)
	if !valid {
		log.Fatal("Ed25519 signature verification failed")
	}
	fmt.Printf("   ✓ Ed25519 signature verified successfully\n\n")

	// Example 4: Demonstrating signature determinism with RSA
	fmt.Println("4. Demonstrating RSA PSS (probabilistic) vs PKCS1v15 (deterministic)...")

	// Sign twice with PSS - should produce different signatures
	sig1, err := rsaSigner.Sign(rand.Reader, hash[:], &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthAuto,
		Hash:       crypto.SHA256,
	})
	if err != nil {
		log.Fatalf("Failed to create PSS signature 1: %v", err)
	}
	sig2, err := rsaSigner.Sign(rand.Reader, hash[:], &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthAuto,
		Hash:       crypto.SHA256,
	})
	if err != nil {
		log.Fatalf("Failed to create PSS signature 2: %v", err)
	}

	if bytes.Equal(sig1, sig2) {
		log.Fatal("Two RSA-PSS signatures of one message are equal")
	}
	fmt.Printf("   ✓ RSA-PSS signatures are probabilistic: signature 1 and 2 differ\n")

	// Sign again with PKCS1v15 - should produce the signature of example 1
	rsaSignature2, err := rsaSigner.Sign(rand.Reader, hash[:], crypto.SHA256)
	if err != nil {
		log.Fatalf("Failed to sign with RSA a second time: %v", err)
	}
	if !bytes.Equal(rsaSignature, rsaSignature2) {
		log.Fatal("Two RSA PKCS1v15 signatures of one message differ")
	}
	fmt.Printf("   ✓ RSA PKCS1v15 signatures are deterministic: both are the same\n")

	// Both PSS signatures should verify successfully
	err = rsa.VerifyPSS(rsaPubKey, crypto.SHA256, hash[:], sig1, &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthAuto,
		Hash:       crypto.SHA256,
	})
	if err != nil {
		log.Fatalf("PSS signature 1 verification failed: %v", err)
	}
	err = rsa.VerifyPSS(rsaPubKey, crypto.SHA256, hash[:], sig2, &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthAuto,
		Hash:       crypto.SHA256,
	})
	if err != nil {
		log.Fatalf("PSS signature 2 verification failed: %v", err)
	}
	fmt.Printf("   ✓ Both PSS signatures verified successfully\n")

	fmt.Println("\n✓ All signing and verification examples completed successfully!")
}
