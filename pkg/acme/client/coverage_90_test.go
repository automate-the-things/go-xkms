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
	"errors"
	"testing"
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
// ACMEError Tests (errors.go)
// =============================================================================

func TestACMEError_ShortType_Coverage90(t *testing.T) {
	err := &ACMEError{
		Type: ErrTypeBadNonce,
	}
	short := err.ShortType()
	if short != "badNonce" {
		t.Errorf("expected 'badNonce', got %q", short)
	}
}

func TestACMEError_Is_Coverage90(t *testing.T) {
	err1 := &ACMEError{Type: ErrTypeBadNonce}
	err2 := &ACMEError{Type: ErrTypeBadNonce}
	err3 := &ACMEError{Type: ErrTypeBadCSR}

	if !err1.Is(err2) {
		t.Error("expected Is to return true for same type")
	}
	if err1.Is(err3) {
		t.Error("expected Is to return false for different type")
	}
	if err1.Is(errors.New("other")) {
		t.Error("expected Is to return false for non-ACMEError")
	}
}

func TestACMEError_IsRetryable_Coverage90(t *testing.T) {
	retryableTypes := []string{
		ErrTypeBadNonce,
		ErrTypeConnection,
		ErrTypeDNS,
		ErrTypeServerInternal,
		ErrTypeRateLimited,
	}
	for _, errType := range retryableTypes {
		err := &ACMEError{Type: errType}
		if !err.IsRetryable() {
			t.Errorf("expected %s to be retryable", errType)
		}
	}

	nonRetryable := &ACMEError{Type: ErrTypeBadCSR}
	if nonRetryable.IsRetryable() {
		t.Error("expected BadCSR to not be retryable")
	}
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
