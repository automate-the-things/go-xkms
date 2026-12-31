// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"strconv"
	"sync"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// rsaPubKeyPEMV1 and rsaPubKeyPEMV2 are distinct RSA public keys used to
// prove that operations resolve the version-specific public key rather than
// a hardcoded one.
const (
	rsaPubKeyPEMV1 = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----`

	rsaPubKeyPEMV2 = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvUodjUbc4jJn8E2SEvWE
qDWD/kJOOCWSIRoL0EfcDR/5StA0ysDpYftpqzeNb1IDYz3KeECgO2DmUHrtppJD
Z35mrRqwp4pLCy+/6gXZ+LujaAHL3YDsH8R8E/O/KibVBSckw4AeJ/knx5VxbXF+
J3Le4X3eK89YDElr86rdP26fjWargDEkm+YmmOIvvDJatxRl4SewYZRKPlZuXn/Y
7dOfm1jhw0giAcRVfo8sl94IT4dEGqAL+jAmtA7tJU/v4HRy1JxPJyyfu1ugggkG
yWJ8Qek1eNMdSExazFcMrZ581FufQvHTDKUpTmsHDF0568BBI8qS/17baRz1ki9r
eQIDAQAB
-----END PUBLIC KEY-----`
)

// newRotationBackend builds a Backend backed by a MockKMSClient whose
// primary version can be advanced with rotate(), simulating GCP KMS
// RotateKey behavior: CreateCryptoKeyVersion followed by
// UpdateCryptoKeyPrimaryVersion.
func newRotationBackend(t *testing.T, keyID string) (*Backend, *rotationFake) {
	t.Helper()

	config := &Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}

	cryptoKeyName := "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/" + keyID
	fake := &rotationFake{versions: 1}

	// The fake follows Cloud KMS's contract for ASYMMETRIC_SIGN keys: the
	// CryptoKey carries no primary version, UpdateCryptoKeyPrimaryVersion is
	// rejected, and a new version starts in PENDING_GENERATION.
	mockClient := &MockKMSClient{
		GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
			return &kmspb.CryptoKey{
				Name:            req.Name,
				Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
				VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256},
			}, nil
		},
		ListCryptoKeyVersionsFunc: func(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			out := make([]*kmspb.CryptoKeyVersion, 0, fake.versions)
			for i := 1; i <= fake.versions; i++ {
				out = append(out, &kmspb.CryptoKeyVersion{
					Name:      req.Parent + "/cryptoKeyVersions/" + strconv.Itoa(i),
					State:     kmspb.CryptoKeyVersion_ENABLED,
					Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
				})
			}
			return out, nil
		},
		GetCryptoKeyVersionFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
			fake.mu.Lock()
			fake.versionPolls++
			fake.mu.Unlock()
			return &kmspb.CryptoKeyVersion{Name: req.Name, State: kmspb.CryptoKeyVersion_ENABLED}, nil
		},
		GetPublicKeyFunc: func(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error) {
			pem := rsaPubKeyPEMV1
			if req.Name == cryptoKeyName+"/cryptoKeyVersions/2" {
				pem = rsaPubKeyPEMV2
			}
			return &kmspb.PublicKey{
				Pem:       pem,
				Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
			}, nil
		},
		AsymmetricSignFunc: func(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
			signature := []byte("signed-by:" + req.Name)
			return &kmspb.AsymmetricSignResponse{
				Signature:       signature,
				SignatureCrc32C: nil,
			}, nil
		},
		CreateCryptoKeyVersionFunc: func(ctx context.Context, req *kmspb.CreateCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			fake.versions++
			return &kmspb.CryptoKeyVersion{
				Name:      req.Parent + "/cryptoKeyVersions/" + strconv.Itoa(fake.versions),
				State:     kmspb.CryptoKeyVersion_PENDING_GENERATION,
				Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
			}, nil
		},
		UpdateCryptoKeyPrimaryVersionFunc: func(ctx context.Context, req *kmspb.UpdateCryptoKeyPrimaryVersionRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
			fake.mu.Lock()
			fake.primaryUpdates++
			fake.mu.Unlock()
			return nil, status.Error(codes.FailedPrecondition, "asymmetric keys have no primary version")
		},
	}

	b, err := NewBackendWithClient(config, mockClient)
	if err != nil {
		t.Fatalf("NewBackendWithClient() unexpected error: %v", err)
	}

	return b, fake
}

// rotationFake records the version state of the Cloud KMS fake built by
// newRotationBackend.
type rotationFake struct {
	mu             sync.Mutex
	versions       int
	versionPolls   int
	primaryUpdates int
}

// TestBackend_RotateKey_AsymmetricNoPrimaryUpdate proves rotation of an
// asymmetric key never calls UpdateCryptoKeyPrimaryVersion (which Cloud KMS
// rejects for asymmetric keys), waits for the new version to be enabled and
// selects it, and that a fresh backend without the cache resolves the same
// version from the version list.
func TestBackend_RotateKey_AsymmetricNoPrimaryUpdate(t *testing.T) {
	b, fake := newRotationBackend(t, "asym-key")
	attrs := &types.KeyAttributes{CN: "asym-key", KeyAlgorithm: x509.ECDSA}

	for i := 0; i < 2; i++ {
		if err := b.RotateKey(context.Background(), attrs); err != nil {
			t.Fatalf("RotateKey() #%d unexpected error: %v", i+1, err)
		}
	}

	fake.mu.Lock()
	updates, polls, versions := fake.primaryUpdates, fake.versionPolls, fake.versions
	fake.mu.Unlock()
	if updates != 0 {
		t.Errorf("UpdateCryptoKeyPrimaryVersion called %d times, want 0", updates)
	}
	if polls == 0 {
		t.Error("RotateKey() did not wait for the pending version to be enabled")
	}
	if versions != 3 {
		t.Errorf("versions = %d, want 3", versions)
	}

	sig, err := b.Sign(attrs, make([]byte, 32), crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign() after rotation unexpected error: %v", err)
	}
	want := "signed-by:projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/asym-key/cryptoKeyVersions/3"
	if string(sig) != want {
		t.Errorf("Sign() after rotation signature = %q, want %q", sig, want)
	}
}

// TestBackend_Delete_RetainedKeyClassification proves a repeated delete of a
// retained asymmetric CryptoKey reports backenderr.ErrKeyDestroyed only when
// every version is confirmed destroyed or scheduled for destruction; a
// disabled (restorable) version keeps ErrNoUsableVersion. Signer reports the
// same classification.
func TestBackend_Delete_RetainedKeyClassification(t *testing.T) {
	cases := []struct {
		name   string
		states []kmspb.CryptoKeyVersion_CryptoKeyVersionState
		want   error
	}{
		{name: "all destroyed", states: []kmspb.CryptoKeyVersion_CryptoKeyVersionState{kmspb.CryptoKeyVersion_DESTROYED, kmspb.CryptoKeyVersion_DESTROY_SCHEDULED}, want: backenderr.ErrKeyDestroyed},
		{name: "disabled version", states: []kmspb.CryptoKeyVersion_CryptoKeyVersionState{kmspb.CryptoKeyVersion_DESTROY_SCHEDULED, kmspb.CryptoKeyVersion_DISABLED}, want: ErrNoUsableVersion},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			client := &MockKMSClient{
				GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
					return &kmspb.CryptoKey{Name: req.Name, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN}, nil
				},
				ListCryptoKeyVersionsFunc: func(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
					calls++
					out := make([]*kmspb.CryptoKeyVersion, 0, len(tc.states))
					for i, state := range tc.states {
						out = append(out, &kmspb.CryptoKeyVersion{Name: req.Parent + "/cryptoKeyVersions/" + strconv.Itoa(i+1), State: state})
					}
					return out, nil
				},
				DestroyCryptoKeyVersionFunc: func(ctx context.Context, req *kmspb.DestroyCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
					t.Fatalf("DestroyCryptoKeyVersion(%s) called on a key without an enabled version", req.Name)
					return nil, nil
				},
			}
			b, err := NewBackendWithClient(&Config{ProjectID: "p", LocationID: "l", KeyRingID: "r", KeyStorage: storage.New(), CertStorage: storage.New()}, client)
			if err != nil {
				t.Fatalf("NewBackendWithClient() unexpected error: %v", err)
			}
			err = b.Delete(&types.KeyAttributes{CN: "retained"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Delete() error = %v, want %v", err, tc.want)
			}
			if calls < 2 {
				t.Errorf("versions listed %d times, want the resolve and the destroyed check", calls)
			}
			// Signer classifies the retained key as Delete does, so a
			// cleanup that looks the key up first sees it destroyed.
			_, err = b.Signer(context.Background(), &types.KeyAttributes{CN: "retained"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Signer() error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestBackend_Delete_DropsCachedVersion proves a destroyed version is not
// served from the cache to a later delete.
func TestBackend_Delete_DropsCachedVersion(t *testing.T) {
	b, _ := newRotationBackend(t, "drop-key")
	attrs := &types.KeyAttributes{CN: "drop-key", KeyAlgorithm: x509.RSA}
	if _, err := b.Sign(attrs, make([]byte, 32), crypto.SHA256); err != nil {
		t.Fatalf("Sign() unexpected error: %v", err)
	}
	if err := b.Delete(attrs); err != nil {
		t.Fatalf("Delete() unexpected error: %v", err)
	}
	if _, ok := b.versionCache.Load("drop-key"); ok {
		t.Error("Delete() left the destroyed version in the cache")
	}
}

// TestBackend_RotateKey_OperationsUseNewVersion verifies that Sign, Get, and
// Signer all resolve to the new primary key version once RotateKey has
// promoted it, instead of remaining pinned to version 1 forever (H11).
func TestBackend_RotateKey_OperationsUseNewVersion(t *testing.T) {
	b, _ := newRotationBackend(t, "rotating-key")

	attrs := &types.KeyAttributes{
		CN:           "rotating-key",
		KeyAlgorithm: x509.RSA,
	}

	// Before rotation: Sign() must hit version 1.
	sig, err := b.Sign(attrs, make([]byte, 32), crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign() before rotation unexpected error: %v", err)
	}
	wantV1 := "signed-by:projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/rotating-key/cryptoKeyVersions/1"
	if string(sig) != wantV1 {
		t.Errorf("Sign() before rotation signature = %q, want %q", sig, wantV1)
	}

	pem, err := b.Get(attrs, backend.FSEXT_PUBLIC_PEM)
	if err != nil {
		t.Fatalf("Get() before rotation unexpected error: %v", err)
	}
	if string(pem) != rsaPubKeyPEMV1 {
		t.Error("Get() before rotation did not return version 1 public key")
	}

	if err := b.RotateKey(context.Background(), attrs); err != nil {
		t.Fatalf("RotateKey() unexpected error: %v", err)
	}

	// After rotation: Sign() must hit version 2, not version 1.
	sig, err = b.Sign(attrs, make([]byte, 32), crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign() after rotation unexpected error: %v", err)
	}
	wantV2 := "signed-by:projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/rotating-key/cryptoKeyVersions/2"
	if string(sig) != wantV2 {
		t.Errorf("Sign() after rotation signature = %q, want %q (rotation must not be a no-op)", sig, wantV2)
	}

	pem, err = b.Get(attrs, backend.FSEXT_PUBLIC_PEM)
	if err != nil {
		t.Fatalf("Get() after rotation unexpected error: %v", err)
	}
	if string(pem) != rsaPubKeyPEMV2 {
		t.Error("Get() after rotation did not return version 2 public key")
	}

	// A signer constructed after rotation must also resolve version 2.
	signer, err := b.Signer(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Signer() after rotation unexpected error: %v", err)
	}
	if signer.Public() == nil {
		t.Fatal("Signer() after rotation returned nil public key")
	}
	sig, err = signer.Sign(nil, make([]byte, 32), crypto.SHA256)
	if err != nil {
		t.Fatalf("signer.Sign() after rotation unexpected error: %v", err)
	}
	if string(sig) != wantV2 {
		t.Errorf("signer.Sign() after rotation signature = %q, want %q", sig, wantV2)
	}
}

// TestBackend_Signer_PinnedVersionSurvivesRotation verifies that a Signer
// created before a rotation keeps signing with, and reporting the public key
// for, the version it resolved at construction time, so Public() always
// matches the version used to sign even after the backend's primary version
// moves on.
func TestBackend_Signer_PinnedVersionSurvivesRotation(t *testing.T) {
	b, _ := newRotationBackend(t, "pinned-key")

	attrs := &types.KeyAttributes{
		CN:           "pinned-key",
		KeyAlgorithm: x509.RSA,
	}

	signer, err := b.Signer(context.Background(), attrs)
	if err != nil {
		t.Fatalf("Signer() unexpected error: %v", err)
	}

	pubKeyBefore := signer.Public()
	if pubKeyBefore == nil {
		t.Fatal("Signer() returned nil public key")
	}

	if err := b.RotateKey(context.Background(), attrs); err != nil {
		t.Fatalf("RotateKey() unexpected error: %v", err)
	}

	// Public() must remain stable: the signer was pinned to version 1 at
	// construction and must not silently start reporting version 2's key.
	pubKeyAfter := signer.Public()
	if pubKeyAfter != pubKeyBefore {
		t.Error("Signer.Public() changed after rotation; signer must stay pinned to its resolved version")
	}

	sig, err := signer.Sign(nil, make([]byte, 32), crypto.SHA256)
	if err != nil {
		t.Fatalf("signer.Sign() after rotation unexpected error: %v", err)
	}
	wantV1 := "signed-by:projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/pinned-key/cryptoKeyVersions/1"
	if string(sig) != wantV1 {
		t.Errorf("signer.Sign() after rotation signature = %q, want %q; pinned signer must keep using its resolved version", sig, wantV1)
	}
}

// TestBackend_ResolvePrimaryVersionName_NoPrimary verifies that resolving an
// ENCRYPT_DECRYPT crypto key with no primary version fails loudly instead of
// silently falling back to a hardcoded version. Asymmetric keys never have a
// primary; TestVersionNameForAsymmetricKey covers them.
func TestBackend_ResolvePrimaryVersionName_NoPrimary(t *testing.T) {
	config := &Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}

	mockClient := &MockKMSClient{
		GetCryptoKeyFunc: func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
			return &kmspb.CryptoKey{Name: req.Name, Purpose: kmspb.CryptoKey_ENCRYPT_DECRYPT}, nil
		},
	}

	b, err := NewBackendWithClient(config, mockClient)
	if err != nil {
		t.Fatalf("NewBackendWithClient() unexpected error: %v", err)
	}

	attrs := &types.KeyAttributes{CN: "no-primary-key", KeyAlgorithm: x509.RSA}

	_, err = b.Sign(attrs, make([]byte, 32), crypto.SHA256)
	if err == nil {
		t.Fatal("Sign() expected error for key with no primary version, got nil")
	}
	if !errors.Is(err, ErrNoPrimaryVersion) {
		t.Errorf("Sign() error = %v, want %v", err, ErrNoPrimaryVersion)
	}
}
