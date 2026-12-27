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

// Package main demonstrates key rotation strategies.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/pkcs8"
	"github.com/jeremyhahn/go-xkms/pkg/storage/file"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// Errors the example's own checks end with.
var (
	errNotECDSA        = errors.New("key is not an ECDSA key")
	errKeyNotRotated   = errors.New("the key is still the one from before the rotation")
	errNotTheNewKey    = errors.New("the stored key is not the one the rotation returned")
	errSignatureFailed = errors.New("signature does not verify")
)

func main() {
	// Create a temporary directory
	tmpDir := filepath.Join(os.TempDir(), "keystore-rotation")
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

	fmt.Println("=== Key Rotation Examples ===")

	// Example 1: Basic key rotation
	fmt.Println("1. Basic Key Rotation")
	demonstrateBasicRotation(ks)

	// Example 2: Scheduled rotation with version tracking
	fmt.Println("\n2. Versioned Key Rotation")
	demonstrateVersionedRotation(ks)

	// Example 3: Blue-green rotation strategy
	fmt.Println("\n3. Blue-Green Rotation Strategy")
	demonstrateBlueGreenRotation(ks)

	// Example 4: Graceful rotation with overlap period
	fmt.Println("\n4. Graceful Rotation with Overlap Period")
	demonstrateGracefulRotation(ks)

	// Example 5: Emergency rotation
	fmt.Println("\n5. Emergency Key Rotation")
	demonstrateEmergencyRotation(ks)

	fmt.Println("\n✓ All key rotation examples completed successfully!")
}

// demonstrateBasicRotation shows a simple key rotation
func demonstrateBasicRotation(ks xkms.Backend) {
	keyAttrs := &types.KeyAttributes{
		CN:           "basic-rotation-key",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	// Generate initial key
	fmt.Println("   a. Generating initial key...")
	key1, err := ks.GenerateECDSA(context.Background(), keyAttrs)
	if err != nil {
		log.Fatalf("Failed to generate key: %v", err)
	}
	fmt.Printf("      ✓ Initial key generated: %T\n", key1)

	// Use the key for some time...
	time.Sleep(100 * time.Millisecond)

	// Rotate the key
	fmt.Println("   b. Rotating key...")
	key2, err := ks.RotateKey(context.Background(), keyAttrs)
	if err != nil {
		log.Fatalf("Failed to rotate key: %v", err)
	}
	fmt.Printf("      ✓ Key rotated: %T\n", key2)

	// Verify the old key is gone: the stored key is the new one
	fmt.Println("   c. Verifying rotation...")
	currentKey, err := ks.GetKey(context.Background(), keyAttrs)
	if err != nil {
		log.Fatalf("Failed to get current key: %v", err)
	}
	fmt.Printf("      ✓ Current key retrieved: %T\n", currentKey)
	if err := verifyRotated(key1, key2, currentKey); err != nil {
		log.Fatalf("Rotation check failed: %v", err)
	}
	fmt.Printf("      ✓ Public key differs from the one before the rotation\n")
	fmt.Printf("      ✓ Rotation completed successfully\n")
}

// demonstrateVersionedRotation shows rotation with version tracking
func demonstrateVersionedRotation(ks xkms.Backend) {
	keyBaseName := "versioned-key"
	versions := []string{"v1", "v2", "v3"}

	fmt.Println("   a. Creating versioned keys...")
	for _, version := range versions {
		keyAttrs := &types.KeyAttributes{
			CN:           fmt.Sprintf("%s-%s", keyBaseName, version),
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{
				Curve: elliptic.P256(),
			},
		}

		_, err := ks.GenerateECDSA(context.Background(), keyAttrs)
		if err != nil {
			log.Fatalf("Failed to generate key %s: %v", version, err)
		}
		fmt.Printf("      ✓ Generated %s-%s\n", keyBaseName, version)

		// Simulate time passing
		time.Sleep(50 * time.Millisecond)
	}

	fmt.Println("   b. Listing all versions...")
	keys, err := ks.ListKeys(context.Background())
	if err != nil {
		log.Fatalf("Failed to list keys: %v", err)
	}

	versionedKeys := 0
	for _, key := range keys {
		if len(key.CN) > len(keyBaseName) && key.CN[:len(keyBaseName)] == keyBaseName {
			fmt.Printf("      - %s\n", key.CN)
			versionedKeys++
		}
	}
	fmt.Printf("      ✓ Found %d versioned keys\n", versionedKeys)

	fmt.Println("   c. Cleaning up old versions (keeping only v3)...")
	for _, version := range []string{"v1", "v2"} {
		keyAttrs := &types.KeyAttributes{
			CN:           fmt.Sprintf("%s-%s", keyBaseName, version),
			KeyType:      backend.KEY_TYPE_TLS,
			StoreType:    backend.STORE_SW,
			KeyAlgorithm: x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{
				Curve: elliptic.P256(),
			},
		}
		err := ks.DeleteKey(context.Background(), keyAttrs)
		if err != nil {
			log.Fatalf("Failed to delete key %s: %v", version, err)
		}
		fmt.Printf("      ✓ Deleted %s-%s\n", keyBaseName, version)
	}
}

// demonstrateBlueGreenRotation shows blue-green deployment style rotation
func demonstrateBlueGreenRotation(ks xkms.Backend) {
	fmt.Println("   a. Blue-Green rotation scenario...")

	// Blue key (current production)
	blueAttrs := &types.KeyAttributes{
		CN:           "service-key-blue",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	// Generate blue key
	fmt.Println("      - Generating blue key (active)...")
	_, err := ks.GenerateECDSA(context.Background(), blueAttrs)
	if err != nil {
		log.Fatalf("Failed to generate blue key: %v", err)
	}
	fmt.Printf("        ✓ Blue key active\n")

	// Simulate production usage
	time.Sleep(100 * time.Millisecond)

	// Green key (new key)
	greenAttrs := &types.KeyAttributes{
		CN:           "service-key-green",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	// Generate green key
	fmt.Println("      - Generating green key (standby)...")
	_, err = ks.GenerateECDSA(context.Background(), greenAttrs)
	if err != nil {
		log.Fatalf("Failed to generate green key: %v", err)
	}
	fmt.Printf("        ✓ Green key ready\n")

	// Switch traffic to green
	fmt.Println("      - Switching to green key...")
	time.Sleep(100 * time.Millisecond)
	fmt.Printf("        ✓ Traffic switched to green\n")

	// Verify green is working
	fmt.Println("      - Verifying green key operation...")
	greenKey, err := ks.GetKey(context.Background(), greenAttrs)
	if err != nil {
		log.Fatalf("Failed to get green key: %v", err)
	}
	if err := verifySigns(greenKey); err != nil {
		log.Fatalf("Green key check failed: %v", err)
	}
	fmt.Printf("        ✓ Green key operational\n")

	// Delete blue key
	fmt.Println("      - Removing blue key...")
	err = ks.DeleteKey(context.Background(), blueAttrs)
	if err != nil {
		log.Fatalf("Failed to delete blue key: %v", err)
	}
	fmt.Printf("        ✓ Blue key removed\n")
	fmt.Printf("      ✓ Blue-Green rotation completed\n")
}

// demonstrateGracefulRotation shows rotation with an overlap period
func demonstrateGracefulRotation(ks xkms.Backend) {
	fmt.Println("   a. Graceful rotation with overlap period...")

	// Current key
	currentAttrs := &types.KeyAttributes{
		CN:           "graceful-key-current",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	fmt.Println("      - Generating current key...")
	_, err := ks.GenerateECDSA(context.Background(), currentAttrs)
	if err != nil {
		log.Fatalf("Failed to generate current key: %v", err)
	}
	fmt.Printf("        ✓ Current key in use\n")

	// Generate next key (overlap begins)
	nextAttrs := &types.KeyAttributes{
		CN:           "graceful-key-next",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	fmt.Println("      - Starting overlap period...")
	fmt.Println("        - Generating next key...")
	_, err = ks.GenerateECDSA(context.Background(), nextAttrs)
	if err != nil {
		log.Fatalf("Failed to generate next key: %v", err)
	}
	fmt.Printf("        ✓ Next key generated\n")

	// Both keys are valid during overlap
	fmt.Println("        - Overlap period: both keys valid...")
	fmt.Println("          * New requests use 'next' key")
	fmt.Println("          * Existing sessions use 'current' key")
	time.Sleep(200 * time.Millisecond) // Simulate overlap period

	// End overlap period
	fmt.Println("      - Ending overlap period...")
	err = ks.DeleteKey(context.Background(), currentAttrs)
	if err != nil {
		log.Fatalf("Failed to delete current key: %v", err)
	}
	fmt.Printf("        ✓ Current key retired\n")
	fmt.Printf("        ✓ Next key is now current\n")
	fmt.Printf("      ✓ Graceful rotation completed\n")
}

// demonstrateEmergencyRotation shows emergency rotation scenario
func demonstrateEmergencyRotation(ks xkms.Backend) {
	fmt.Println("   a. Emergency rotation scenario...")

	compromisedAttrs := &types.KeyAttributes{
		CN:           "compromised-key",
		KeyType:      backend.KEY_TYPE_TLS,
		StoreType:    backend.STORE_SW,
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	// Generate key
	fmt.Println("      - Initial key in use...")
	compromisedKey, err := ks.GenerateECDSA(context.Background(), compromisedAttrs)
	if err != nil {
		log.Fatalf("Failed to generate key: %v", err)
	}

	// Simulate compromise detection
	time.Sleep(100 * time.Millisecond)
	fmt.Println("      - ⚠️  SECURITY ALERT: Key compromise detected!")

	// Immediate rotation
	fmt.Println("      - Executing emergency rotation...")
	startTime := time.Now()

	// Rotate key immediately
	newKey, err := ks.RotateKey(context.Background(), compromisedAttrs)
	if err != nil {
		log.Fatalf("Failed to rotate key: %v", err)
	}

	rotationTime := time.Since(startTime)
	fmt.Printf("        ✓ Key rotated in %v\n", rotationTime)
	fmt.Printf("        ✓ New key type: %T\n", newKey)

	// Verify new key: the compromised one must not be in use any more
	fmt.Println("      - Verifying new key...")
	storedKey, err := ks.GetKey(context.Background(), compromisedAttrs)
	if err != nil {
		log.Fatalf("Failed to get new key: %v", err)
	}
	if err := verifyRotated(compromisedKey, newKey, storedKey); err != nil {
		log.Fatalf("Emergency rotation check failed: %v", err)
	}
	fmt.Printf("        ✓ Compromised key replaced: the public key differs\n")
	if err := verifySigns(storedKey); err != nil {
		log.Fatalf("New key check failed: %v", err)
	}
	fmt.Printf("        ✓ New key operational\n")
	fmt.Printf("      ✓ Emergency rotation completed\n")
}

// verifyRotated checks that a rotation replaced the key: the stored key must
// not have the public key from before the rotation, and must have the one the
// rotation returned.
func verifyRotated(before, rotated, stored crypto.PrivateKey) error {
	oldPub, err := ecdsaPublicKey(before)
	if err != nil {
		return err
	}
	newPub, err := ecdsaPublicKey(rotated)
	if err != nil {
		return err
	}
	storedPub, err := ecdsaPublicKey(stored)
	if err != nil {
		return err
	}

	if storedPub.Equal(oldPub) {
		return errKeyNotRotated
	}
	if !storedPub.Equal(newPub) {
		return errNotTheNewKey
	}
	return nil
}

// verifySigns checks that a key works: it signs a message and verifies the
// signature with the public key.
func verifySigns(key crypto.PrivateKey) error {
	pub, err := ecdsaPublicKey(key)
	if err != nil {
		return err
	}
	hash := sha256.Sum256([]byte("message signed after the rotation"))
	signature, err := key.(crypto.Signer).Sign(rand.Reader, hash[:], crypto.SHA256)
	if err != nil {
		return fmt.Errorf("failed to sign: %w", err)
	}
	if !ecdsa.VerifyASN1(pub, hash[:], signature) {
		return errSignatureFailed
	}
	return nil
}

// ecdsaPublicKey returns the public key of an ECDSA private key.
func ecdsaPublicKey(key crypto.PrivateKey) (*ecdsa.PublicKey, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: %T", errNotECDSA, key)
	}
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: %T", errNotECDSA, key)
	}
	return pub, nil
}
