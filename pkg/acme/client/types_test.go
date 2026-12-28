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

package client

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// =============================================================================
// encodePrivateKeyPEM Tests (types.go)
// =============================================================================

func TestEncodePrivateKeyPEM_Coverage90(t *testing.T) {
	t.Run("RSA key", func(t *testing.T) {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		pemBytes, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Contains(pemBytes, []byte("RSA PRIVATE KEY")) {
			t.Error("expected RSA PRIVATE KEY block")
		}
	})

	t.Run("ECDSA key", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pemBytes, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Contains(pemBytes, []byte("EC PRIVATE KEY")) {
			t.Error("expected EC PRIVATE KEY block")
		}
	})

	t.Run("Ed25519 key", func(t *testing.T) {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		pemBytes, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Contains(pemBytes, []byte("PRIVATE KEY")) {
			t.Error("expected PRIVATE KEY block")
		}
	})

	t.Run("unsupported key type", func(t *testing.T) {
		_, err := encodePrivateKeyPEM("not a key")
		if !errors.Is(err, ErrUnsupportedKeyType) {
			t.Errorf("expected ErrUnsupportedKeyType, got %v", err)
		}
	})
}

// =============================================================================
// Type String Methods
// =============================================================================

func TestTypeStringMethods_Coverage90(t *testing.T) {
	t.Run("AuthorizationType.String", func(t *testing.T) {
		at := AuthzTypeDNS
		if at.String() != "dns" {
			t.Errorf("expected 'dns', got %q", at.String())
		}
	})

	t.Run("ChallengeType.String", func(t *testing.T) {
		ct := ChallengeTypeHTTP01
		if ct.String() != "http-01" {
			t.Errorf("expected 'http-01', got %q", ct.String())
		}
	})

	t.Run("AccountStatus.String", func(t *testing.T) {
		as := AccountStatusValid
		if as.String() != "valid" {
			t.Errorf("expected 'valid', got %q", as.String())
		}
	})

	t.Run("OrderStatus.String", func(t *testing.T) {
		os := OrderStatusPending
		if os.String() != "pending" {
			t.Errorf("expected 'pending', got %q", os.String())
		}
	})
}

// =============================================================================
// CertificateRequest Validation
// =============================================================================

func TestCertificateRequestValidate_Coverage90(t *testing.T) {
	t.Run("missing AuthzType", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzValue:    "example.com",
			ChallengeType: "http-01",
			CSR:           []byte("csr"),
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingAuthzType) {
			t.Errorf("expected ErrMissingAuthzType, got %v", err)
		}
	})

	t.Run("missing AuthzValue", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:     "dns",
			ChallengeType: "http-01",
			CSR:           []byte("csr"),
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingAuthzValue) {
			t.Errorf("expected ErrMissingAuthzValue, got %v", err)
		}
	})

	t.Run("missing ChallengeType", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:  "dns",
			AuthzValue: "example.com",
			CSR:        []byte("csr"),
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingChallengeType) {
			t.Errorf("expected ErrMissingChallengeType, got %v", err)
		}
	})

	t.Run("missing CSR", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:     "dns",
			AuthzValue:    "example.com",
			ChallengeType: "http-01",
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingCSR) {
			t.Errorf("expected ErrMissingCSR, got %v", err)
		}
	})

	t.Run("valid request", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:     "dns",
			AuthzValue:    "example.com",
			ChallengeType: "http-01",
			CSR:           []byte("csr"),
		}
		err := req.Validate()
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

// =============================================================================
// Type Tests
// =============================================================================

func TestChallengeTypes_Coverage91(t *testing.T) {
	t.Run("ChallengeTypeDNS01", func(t *testing.T) {
		if ChallengeTypeDNS01.String() != "dns-01" {
			t.Errorf("expected 'dns-01', got %q", ChallengeTypeDNS01.String())
		}
	})

	t.Run("ChallengeTypeTLSALPN01", func(t *testing.T) {
		if ChallengeTypeTLSALPN01.String() != "tls-alpn-01" {
			t.Errorf("expected 'tls-alpn-01', got %q", ChallengeTypeTLSALPN01.String())
		}
	})
}

func TestAccountStatus_Coverage91(t *testing.T) {
	statuses := []AccountStatus{
		AccountStatusValid,
		AccountStatusDeactivated,
		AccountStatusRevoked,
	}

	for _, status := range statuses {
		s := status.String()
		if s == "" {
			t.Errorf("expected non-empty string for status %v", status)
		}
	}
}

func TestOrderStatus_Coverage91(t *testing.T) {
	statuses := []OrderStatus{
		OrderStatusPending,
		OrderStatusReady,
		OrderStatusProcessing,
		OrderStatusValid,
		OrderStatusInvalid,
	}

	for _, status := range statuses {
		s := status.String()
		if s == "" {
			t.Errorf("expected non-empty string for status %v", status)
		}
	}
}

// =============================================================================
// encodePrivateKeyPEM Tests
// =============================================================================

func TestEncodePrivateKeyPEM_Coverage91(t *testing.T) {
	t.Run("RSA key", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("failed to generate RSA key: %v", err)
		}

		pemData, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		block, _ := pem.Decode(pemData)
		if block == nil {
			t.Fatal("failed to decode PEM")
		}
		if block.Type != "RSA PRIVATE KEY" {
			t.Errorf("expected 'RSA PRIVATE KEY', got %q", block.Type)
		}
	})

	t.Run("ECDSA key", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("failed to generate ECDSA key: %v", err)
		}

		pemData, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		block, _ := pem.Decode(pemData)
		if block == nil {
			t.Fatal("failed to decode PEM")
		}
		if block.Type != "EC PRIVATE KEY" {
			t.Errorf("expected 'EC PRIVATE KEY', got %q", block.Type)
		}
	})

	t.Run("Ed25519 key", func(t *testing.T) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("failed to generate Ed25519 key: %v", err)
		}

		pemData, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		block, _ := pem.Decode(pemData)
		if block == nil {
			t.Fatal("failed to decode PEM")
		}
		if block.Type != "PRIVATE KEY" {
			t.Errorf("expected 'PRIVATE KEY', got %q", block.Type)
		}
	})

	t.Run("unsupported key type", func(t *testing.T) {
		_, err := encodePrivateKeyPEM("not a key")
		if !errors.Is(err, ErrUnsupportedKeyType) {
			t.Errorf("expected ErrUnsupportedKeyType, got %v", err)
		}
	})
}

// TestEnrollmentResult_Coverage tests EnrollmentResult struct
func TestEnrollmentResult_Coverage(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	iakTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "IAK"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	iakDER, _ := x509.CreateCertificate(rand.Reader, iakTemplate, iakTemplate, &key.PublicKey, key)
	iakCert, _ := x509.ParseCertificate(iakDER)

	idevidTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "IDevID"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	idevidDER, _ := x509.CreateCertificate(rand.Reader, idevidTemplate, idevidTemplate, &key.PublicKey, key)
	idevidCert, _ := x509.ParseCertificate(idevidDER)

	result := &EnrollmentResult{
		IAKCertificate:    iakCert,
		IDevIDCertificate: idevidCert,
	}

	assert.NotNil(t, result.IAKCertificate)
	assert.NotNil(t, result.IDevIDCertificate)
	assert.Equal(t, "IAK", result.IAKCertificate.Subject.CommonName)
	assert.Equal(t, "IDevID", result.IDevIDCertificate.Subject.CommonName)
}

// =============================================================================
// encodePrivateKeyPEM ECDSA Marshal Error Path
// =============================================================================

func TestEncodePrivateKeyPEM_ECDSAMarshalErrorCoverageFinal(t *testing.T) {
	// Create an ECDSA key with a nil curve to trigger the marshal error.
	// The raw X/Y/D fields are assigned directly and SA1019 is suppressed
	// deliberately: a key with NO curve cannot be produced by any supported
	// constructor -- ecdsa.ParseRawPrivateKey and ParseUncompressedPublicKey
	// both require a curve and validate against it -- and a key that fails to
	// marshal is precisely the input this error path exists to handle.
	invalidKey := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: nil,           // Invalid curve
			X:     big.NewInt(1), //nolint:staticcheck // SA1019: see above
			Y:     big.NewInt(1), //nolint:staticcheck // SA1019: see above
		},
		D: big.NewInt(1), //nolint:staticcheck // SA1019: see above
	}

	_, err := encodePrivateKeyPEM(invalidKey)
	if err == nil {
		t.Error("expected error for invalid ECDSA key")
	}
}

// =============================================================================
// encodePrivateKeyPEM Ed25519 Success Path
// =============================================================================

func TestEncodePrivateKeyPEM_Ed25519SuccessCoverageFinal(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}

	pemData, err := encodePrivateKeyPEM(priv)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if len(pemData) == 0 {
		t.Error("expected non-empty PEM output")
	}

	// Verify PEM structure
	block, _ := pem.Decode(pemData)
	if block == nil {
		t.Error("expected valid PEM block")
		return
	}
	if block.Type != "PRIVATE KEY" {
		t.Errorf("expected type 'PRIVATE KEY', got %s", block.Type)
	}
}
