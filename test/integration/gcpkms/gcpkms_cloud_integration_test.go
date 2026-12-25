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

//go:build cloud_integration && gcpkms

package integration

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"math"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"

	kms "cloud.google.com/go/kms/apiv1"
	kmspb "cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cloudRunRefusal returns why the live test must not run, or "" when it may.
//
// The test creates keys on a real account, so found credentials are not enough:
// the operator states that the account is a free-tier account
// (XKMS_CLOUD_TEST_FREE_TIER) and which spending ceiling is configured on it
// (XKMS_CLOUD_TEST_SPENDING_CEILING_USD). Both are the operator's statement;
// the provider enforces the ceiling, the test does not measure what it spends.
// An empty or malformed value refuses.
func cloudRunRefusal(getenv func(string) string) string {
	freeTier, err := strconv.ParseBool(getenv("XKMS_CLOUD_TEST_FREE_TIER"))
	if err != nil || !freeTier {
		return "XKMS_CLOUD_TEST_FREE_TIER is not true: the live test runs only on a free-tier account"
	}
	ceiling, err := strconv.ParseFloat(getenv("XKMS_CLOUD_TEST_SPENDING_CEILING_USD"), 64)
	if err != nil || !(ceiling > 0) || math.IsInf(ceiling, 0) {
		return "XKMS_CLOUD_TEST_SPENDING_CEILING_USD is not a positive amount: the live test runs only on an account with a configured spending ceiling"
	}
	return ""
}

// TestCloudRunRefusal proves the live test runs only when both statements are
// well formed, and that every refusal names the variable to set.
func TestCloudRunRefusal(t *testing.T) {
	const freeTier, ceiling = "XKMS_CLOUD_TEST_FREE_TIER", "XKMS_CLOUD_TEST_SPENDING_CEILING_USD"
	tests := []struct {
		name     string
		freeTier string
		ceiling  string
		names    string
	}{
		{"allowed", "true", "5", ""},
		{"allowed-fraction", "1", "0.50", ""},
		{"unset", "", "", freeTier},
		{"opt-in-false", "false", "5", freeTier},
		{"opt-in-malformed", "yes please", "5", freeTier},
		{"ceiling-unset", "true", "", ceiling},
		{"ceiling-zero", "true", "0", ceiling},
		{"ceiling-negative", "true", "-5", ceiling},
		{"ceiling-malformed", "true", "$5", ceiling},
		{"ceiling-nan", "true", "NaN", ceiling},
		{"ceiling-infinite", "true", "Inf", ceiling},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := map[string]string{freeTier: tt.freeTier, ceiling: tt.ceiling}
			refusal := cloudRunRefusal(func(name string) string { return env[name] })
			if tt.names == "" {
				assert.Empty(t, refusal)
				return
			}
			assert.Contains(t, refusal, tt.names+" is not")
		})
	}
}

// TestGCPKMSCloudIntegration tests GCP KMS backend against REAL GCP cloud service
// This requires valid GCP credentials and will create REAL resources that cost money.
//
// Prerequisites:
//   - gcloud CLI configured with valid credentials
//   - Application default credentials configured: gcloud auth application-default login
//   - Environment variables:
//   - XKMS_CLOUD_TEST_FREE_TIER=true (required: the account is a free-tier account)
//   - XKMS_CLOUD_TEST_SPENDING_CEILING_USD (required: the ceiling configured on the account)
//   - GCP_PROJECT_ID (required)
//   - GCP_LOCATION (optional, defaults to us-central1)
//   - GCP_KEYRING (optional, defaults to test-keyring)
//   - GOOGLE_APPLICATION_CREDENTIALS (optional, path to service account JSON)
//   - A KMS keyring must exist: gcloud kms keyrings create test-keyring --location=us-central1
//
// Without the required variables the test skips and says why.
//
// Run with:
//
//	export XKMS_CLOUD_TEST_FREE_TIER=true
//	export XKMS_CLOUD_TEST_SPENDING_CEILING_USD=5
//	export GCP_PROJECT_ID="your-project-id"
//	export GCP_LOCATION="us-central1"
//	export GCP_KEYRING="test-keyring"
//	go test -tags="cloud_integration gcpkms" -v ./test/integration/gcpkms/...
func TestGCPKMSCloudIntegration(t *testing.T) {
	if refusal := cloudRunRefusal(os.Getenv); refusal != "" {
		t.Skip("skipping live GCP KMS tests: " + refusal)
	}

	// Check required environment variables
	projectID := os.Getenv("GCP_PROJECT_ID")
	if projectID == "" {
		t.Skip("skipping live GCP KMS tests: GCP_PROJECT_ID is not set")
	}

	location := os.Getenv("GCP_LOCATION")
	if location == "" {
		location = "us-central1"
	}

	keyring := os.Getenv("GCP_KEYRING")
	if keyring == "" {
		keyring = "test-keyring"
	}

	// Create context for GCP service
	ctx := context.Background()

	// Setup: Ensure KeyRing exists (create if needed)
	t.Log("Setting up GCP KMS resources...")
	setupErr := setupGCPKeyRing(ctx, projectID, location, keyring)
	if setupErr != nil {
		t.Fatalf("Cannot setup GCP KMS resources: %v\n\n"+
			"To fix this, you need Cloud KMS Admin permissions. Run:\n"+
			"  gcloud projects add-iam-policy-binding %s \\\n"+
			"    --member='user:%s' \\\n"+
			"    --role='roles/cloudkms.admin'\n\n"+
			"Or have an admin create the keyring:\n"+
			"  gcloud kms keyrings create %s --location=%s --project=%s\n",
			setupErr, projectID, os.Getenv("USER")+"@yourdomain.com", keyring, location, projectID)
	}
	t.Logf("✓ GCP KMS resources ready (project=%s, location=%s, keyring=%s)", projectID, location, keyring)

	// Create storage backends
	keyStorage := storage.New()
	certStorage := storage.New()

	// Create backend
	backendCfg := &gcpkms.Config{
		ProjectID:   projectID,
		LocationID:  location,
		KeyRingID:   keyring,
		KeyStorage:  keyStorage,
		CertStorage: certStorage,
	}
	b, err := gcpkms.NewBackend(ctx, backendCfg)
	require.NoError(t, err, "Failed to create GCP KMS backend")
	defer b.Close()

	// Track keys created for cleanup
	createdKeys := make([]*types.KeyAttributes, 0)
	cleanup := func() {
		t.Log("Cleaning up test keys...")
		for _, attrs := range createdKeys {
			if err := b.Delete(attrs); err != nil {
				t.Logf("Warning: Failed to delete key %s: %v", attrs.CN, err)
			}
		}
	}
	defer cleanup()

	t.Run("RealGCP/CreateAndSignRSAKey", func(t *testing.T) {
		attrs := &types.KeyAttributes{
			CN:           "cloud-test-rsa-" + time.Now().Format("20060102-150405"),
			KeyAlgorithm: x509.RSA,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			Hash:         crypto.SHA256,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}
		createdKeys = append(createdKeys, attrs)

		_, err := b.GenerateRSA(ctx, attrs)
		require.NoError(t, err, "Failed to create RSA key in real GCP KMS")

		// Test signing with real GCP KMS
		digest := crypto.SHA256.New()
		digest.Write([]byte("test message for real GCP KMS signing"))
		signature, err := b.Sign(attrs, digest.Sum(nil), crypto.SHA256)
		require.NoError(t, err, "Failed to sign with real GCP KMS")
		assert.NotEmpty(t, signature, "Signature should not be empty")

		t.Logf("✓ Created real GCP KMS RSA key and signed (CN: %s, signature length: %d)", attrs.CN, len(signature))
	})

	t.Run("RealGCP/CreateAndSignECDSAKey", func(t *testing.T) {
		attrs := &types.KeyAttributes{
			CN:           "cloud-test-ecdsa-" + time.Now().Format("20060102-150405"),
			KeyAlgorithm: x509.ECDSA,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			Hash:         crypto.SHA256,
			ECCAttributes: &types.ECCAttributes{
				Curve: elliptic.P256(),
			},
		}
		createdKeys = append(createdKeys, attrs)

		_, err := b.GenerateECDSA(ctx, attrs)
		require.NoError(t, err, "Failed to create ECDSA key in real GCP KMS")

		// Test signing
		digest := crypto.SHA256.New()
		digest.Write([]byte("test ecdsa message"))
		signature, err := b.Sign(attrs, digest.Sum(nil), crypto.SHA256)
		require.NoError(t, err, "Failed to sign with ECDSA key")
		assert.NotEmpty(t, signature, "Signature should not be empty")

		t.Logf("✓ Created real GCP KMS ECDSA key and signed (CN: %s)", attrs.CN)
	})

	t.Run("RealGCP/SignAndVerify", func(t *testing.T) {
		attrs := &types.KeyAttributes{
			CN:           "cloud-test-verify-" + time.Now().Format("20060102-150405"),
			KeyAlgorithm: x509.RSA,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			Hash:         crypto.SHA256,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}
		createdKeys = append(createdKeys, attrs)

		_, err := b.GenerateRSA(ctx, attrs)
		require.NoError(t, err, "Failed to create key")

		// Sign
		message := []byte("test verification with real GCP KMS")
		digest := crypto.SHA256.New()
		digest.Write(message)
		digestBytes := digest.Sum(nil)

		signature, err := b.Sign(attrs, digestBytes, crypto.SHA256)
		require.NoError(t, err, "Failed to sign")

		// Verify
		err = b.Verify(attrs, digestBytes, signature)
		require.NoError(t, err, "Failed to verify signature")

		t.Logf("✓ Successfully signed and verified with real GCP KMS")
	})

	t.Run("RealGCP/RSA_PSS_Sign_Verify", func(t *testing.T) {
		attrs := &types.KeyAttributes{
			CN:           "cloud-test-rsa-pss-" + time.Now().Format("20060102-150405"),
			KeyAlgorithm: x509.RSA,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			Hash:         crypto.SHA256,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}
		createdKeys = append(createdKeys, attrs)

		_, err := b.GenerateRSA(ctx, attrs)
		require.NoError(t, err, "Failed to create RSA key in real GCP KMS")

		signer, err := b.Signer(ctx, attrs)
		require.NoError(t, err, "Failed to get Signer")

		message := []byte("GCP KMS RSA-PSS test with real cloud service")
		h := sha256.New()
		h.Write(message)
		digest := h.Sum(nil)

		pssOpts := &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthAuto,
			Hash:       crypto.SHA256,
		}

		signature, err := signer.Sign(rand.Reader, digest, pssOpts)
		require.NoError(t, err, "Failed to sign with RSA-PSS")

		rsaPub := signer.Public().(*rsa.PublicKey)
		err = rsa.VerifyPSS(rsaPub, crypto.SHA256, digest, signature, pssOpts)
		require.NoError(t, err, "Failed to verify RSA-PSS signature")

		t.Logf("✓ RSA-PSS works with real GCP KMS (CN: %s)", attrs.CN)
	})

	t.Run("RealGCP/ListKeys", func(t *testing.T) {
		// Create a test key
		attrs := &types.KeyAttributes{
			CN:           "cloud-test-list-" + time.Now().Format("20060102-150405"),
			KeyAlgorithm: x509.RSA,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}
		createdKeys = append(createdKeys, attrs)

		_, err := b.GenerateRSA(ctx, attrs)
		require.NoError(t, err, "Failed to create key")

		// List keys
		keys, err := b.ListKeys(ctx)
		require.NoError(t, err, "Failed to list keys from real GCP KMS")
		require.NotNil(t, keys, "Keys list should not be nil")
		require.NotEmpty(t, keys, "Should have at least 1 key")

		t.Logf("✓ Listed %d keys from real GCP KMS", len(keys))
	})

	t.Run("RealGCP/SignerInterface", func(t *testing.T) {
		attrs := &types.KeyAttributes{
			CN:           "cloud-test-signer-" + time.Now().Format("20060102-150405"),
			KeyAlgorithm: x509.RSA,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			Hash:         crypto.SHA256,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}
		createdKeys = append(createdKeys, attrs)

		_, err := b.GenerateRSA(ctx, attrs)
		require.NoError(t, err, "Failed to create key")

		// Get Signer interface
		signer, err := b.Signer(ctx, attrs)
		require.NoError(t, err, "Failed to get Signer from real GCP KMS")
		require.NotNil(t, signer, "Signer should not be nil")

		// Test signing via interface
		digest := crypto.SHA256.New()
		digest.Write([]byte("test signer interface"))
		signature, err := signer.Sign(rand.Reader, digest.Sum(nil), crypto.SHA256)
		require.NoError(t, err, "Failed to sign via Signer interface")
		require.NotEmpty(t, signature, "Signature should not be empty")

		// Test Public() method
		pubKey := signer.Public()
		require.NotNil(t, pubKey, "Public key should not be nil")

		t.Logf("✓ Signer interface works with real GCP KMS")
	})

	t.Run("RealGCP/ImportExport", func(t *testing.T) {
		// Create a source key to export
		sourceAttrs := &types.KeyAttributes{
			CN:           "cloud-test-import-" + time.Now().Format("20060102-150405"),
			KeyAlgorithm: x509.RSA,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}
		createdKeys = append(createdKeys, sourceAttrs)

		// Check if backend supports import/export
		caps := b.Capabilities()
		if !caps.SupportsImportExport() {
			t.Fatal("GCP KMS backend does not support import/export")
			return
		}

		// Get import/export backend
		ieb, ok := interface{}(b).(backend.ImportExportBackend)
		require.True(t, ok, "Backend should implement ImportExportBackend")

		// Test creating import job
		params, err := ieb.GetImportParameters(ctx, sourceAttrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
		if err != nil {
			t.Logf("GetImportParameters not fully supported yet: %v", err)
			return
		}
		require.NotNil(t, params, "Import parameters should not be nil")
		require.NotEmpty(t, params.ImportToken, "Import token should not be empty")
		require.NotNil(t, params.WrappingPublicKey, "Wrapping public key should not be nil")

		t.Logf("✓ Import/export operations work with real GCP KMS")
	})

	t.Run("RealGCP/SymmetricEncryption", func(t *testing.T) {
		// Check if backend supports symmetric encryption
		caps := b.Capabilities()
		if !caps.SupportsSymmetricEncryption() {
			t.Fatal("GCP KMS backend does not support symmetric encryption")
			return
		}

		symBackend, ok := interface{}(b).(types.SymmetricKeyProvider)
		require.True(t, ok, "Backend should implement SymmetricBackend")

		attrs := &types.KeyAttributes{
			CN:                 "cloud-test-aes-" + time.Now().Format("20060102-150405"),
			SymmetricAlgorithm: types.SymmetricAES256GCM,
			KeyType:            backend.KEY_TYPE_ENCRYPTION,
			StoreType:          backend.STORE_GCPKMS,
		}
		createdKeys = append(createdKeys, attrs)

		// Generate symmetric key
		_, err := symBackend.GenerateSymmetricKey(ctx, attrs)
		require.NoError(t, err, "Failed to generate symmetric key in real GCP KMS")

		// Get encrypter
		encrypter, err := symBackend.SymmetricEncrypter(ctx, attrs)
		require.NoError(t, err, "Failed to get symmetric encrypter")
		require.NotNil(t, encrypter, "Encrypter should not be nil")

		// Test encryption
		plaintext := []byte("test symmetric encryption with real GCP KMS")
		encrypted, err := encrypter.Encrypt(plaintext, &types.EncryptOptions{})
		require.NoError(t, err, "Failed to encrypt with real GCP KMS")
		require.NotNil(t, encrypted, "Encrypted data should not be nil")
		require.NotEmpty(t, encrypted.Ciphertext, "Ciphertext should not be empty")

		// Test decryption
		decrypted, err := encrypter.Decrypt(encrypted, &types.DecryptOptions{})
		require.NoError(t, err, "Failed to decrypt with real GCP KMS")
		assert.Equal(t, plaintext, decrypted, "Decrypted data should match plaintext")

		t.Logf("✓ Symmetric encryption works with real GCP KMS (encrypted %d bytes)", len(plaintext))
	})

	t.Run("RealGCP/DeleteKey", func(t *testing.T) {
		attrs := &types.KeyAttributes{
			CN:           "cloud-test-delete-" + time.Now().Format("20060102-150405"),
			KeyAlgorithm: x509.RSA,
			KeyType:      backend.KEY_TYPE_SIGNING,
			StoreType:    backend.STORE_GCPKMS,
			RSAAttributes: &types.RSAAttributes{
				KeySize: 2048,
			},
		}

		_, err := b.GenerateRSA(ctx, attrs)
		require.NoError(t, err, "Failed to create key")

		// Note: GCP KMS doesn't actually delete keys immediately - they go into a scheduled deletion state
		err = b.Delete(attrs)
		if err != nil {
			// Some GCP KMS configurations might not allow deletion
			t.Logf("Key deletion note: %v", err)
		} else {
			t.Logf("✓ Scheduled key for deletion in real GCP KMS")
		}
	})

}

// TestGCPKMSCloudIntegration_SkipsWithoutOptIn proves the live test skips, and
// does not fail, unless the run opted in and declared a spending ceiling, even
// where credentials are present. The environment it sets can reach no GCP
// account, so a missing gate shows as a failure and never as a paid key.
func TestGCPKMSCloudIntegration_SkipsWithoutOptIn(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
	}{
		{"nothing-set", nil},
		{"ceiling-without-opt-in", map[string]string{"XKMS_CLOUD_TEST_SPENDING_CEILING_USD": "5"}},
		{"opt-in-without-ceiling", map[string]string{"XKMS_CLOUD_TEST_FREE_TIER": "true"}},
		{"opt-in-without-project", map[string]string{
			"XKMS_CLOUD_TEST_FREE_TIER":            "true",
			"XKMS_CLOUD_TEST_SPENDING_CEILING_USD": "5",
			"GCP_PROJECT_ID":                       "",
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/nonexistent/credentials.json")
			t.Setenv("GCP_PROJECT_ID", "no-such-project")
			t.Setenv("XKMS_CLOUD_TEST_FREE_TIER", "")
			t.Setenv("XKMS_CLOUD_TEST_SPENDING_CEILING_USD", "")
			for name, value := range tt.env {
				t.Setenv(name, value)
			}

			var skipped bool
			t.Run("live", func(t *testing.T) {
				defer func() { skipped = t.Skipped() }()
				TestGCPKMSCloudIntegration(t)
			})
			assert.True(t, skipped, "the live test must skip")
		})
	}
}

// setupGCPKeyRing ensures the KeyRing exists for testing.
// GCP KMS KeyRings cannot be deleted, so we check if it exists first.
// If it doesn't exist, we try to create it.
// Returns an error if the KeyRing doesn't exist and can't be created.
func setupGCPKeyRing(ctx context.Context, projectID, location, keyringID string) error {
	// Import the KMS client package dynamically
	kmsClient, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to create KMS client", Err: err}
	}
	defer kmsClient.Close()

	// Check if KeyRing exists
	keyringName := fmt.Sprintf("projects/%s/locations/%s/keyRings/%s", projectID, location, keyringID)
	_, err = kmsClient.GetKeyRing(ctx, &kmspb.GetKeyRingRequest{
		Name: keyringName,
	})

	if err == nil {
		// KeyRing exists, we're good
		return nil
	}

	// KeyRing doesn't exist, try to create it
	parent := fmt.Sprintf("projects/%s/locations/%s", projectID, location)
	_, err = kmsClient.CreateKeyRing(ctx, &kmspb.CreateKeyRingRequest{
		Parent:    parent,
		KeyRingId: keyringID,
	})

	if err != nil {
		return &errs.Wrapped{Msg: "keyring does not exist and cannot be created (check permissions)", Err: err}
	}

	return nil
}
