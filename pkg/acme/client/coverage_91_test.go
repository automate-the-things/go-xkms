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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"testing"
)

// =============================================================================
// Type Coverage Tests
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

// =============================================================================
// Identifier Tests
// =============================================================================

func TestIdentifier_Coverage91(t *testing.T) {
	t.Run("DNS identifier", func(t *testing.T) {
		id := Identifier{
			Type:  "dns",
			Value: "example.com",
		}
		if id.Type != "dns" {
			t.Errorf("expected type 'dns', got %q", id.Type)
		}
		if id.Value != "example.com" {
			t.Errorf("expected value 'example.com', got %q", id.Value)
		}
	})

	t.Run("IP identifier", func(t *testing.T) {
		id := Identifier{
			Type:  "ip",
			Value: "192.168.1.1",
		}
		if id.Type != "ip" {
			t.Errorf("expected type 'ip', got %q", id.Type)
		}
	})
}
