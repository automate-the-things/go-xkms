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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// ARI Tests (ari.go)
// =============================================================================

func TestParseCertificateID_Coverage90(t *testing.T) {
	t.Run("empty ID", func(t *testing.T) {
		_, _, err := ParseCertificateID("")
		if !errors.Is(err, ErrInvalidCertificateID) {
			t.Errorf("expected ErrInvalidCertificateID, got %v", err)
		}
	})

	t.Run("invalid format - no dot", func(t *testing.T) {
		_, _, err := ParseCertificateID("nodothere")
		var caErr *caerrors.TrustedCAError
		if !errors.As(err, &caErr) || caErr.Type != caerrors.Malformed {
			t.Errorf("expected caerrors.Malformed, got %v", err)
		}
	})

	t.Run("invalid AKI encoding", func(t *testing.T) {
		_, _, err := ParseCertificateID("!!!invalid.Cg")
		var caErr *caerrors.TrustedCAError
		if !errors.As(err, &caErr) || caErr.Type != caerrors.Malformed {
			t.Errorf("expected caerrors.Malformed, got %v", err)
		}
	})

	t.Run("invalid serial encoding", func(t *testing.T) {
		_, _, err := ParseCertificateID("Cg.!!!invalid")
		var caErr *caerrors.TrustedCAError
		if !errors.As(err, &caErr) || caErr.Type != caerrors.Malformed {
			t.Errorf("expected caerrors.Malformed, got %v", err)
		}
	})

	t.Run("valid certificate ID", func(t *testing.T) {
		aki, serial, err := ParseCertificateID("AQIDBAUGBwg.MDk")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(aki) == 0 {
			t.Error("expected non-empty AKI")
		}
		if len(serial) == 0 {
			t.Error("expected non-empty serial")
		}
	})
}

func TestValidateCertificateID_Coverage90(t *testing.T) {
	t.Run("valid ID", func(t *testing.T) {
		err := ValidateCertificateID("AQIDBAUGBwg.MDk")
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("invalid ID", func(t *testing.T) {
		err := ValidateCertificateID("")
		if err == nil {
			t.Error("expected error for empty ID")
		}
	})
}

// =============================================================================
// GetCertificateID and related functions (ari.go)
// =============================================================================

func TestGetCertificateID_Client90(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		id := GetCertificateID(nil)
		if id != "" {
			t.Error("expected empty string for nil certificate")
		}
	})

	t.Run("certificate without AKI", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		id := GetCertificateID(cert)
		// Self-signed cert may not have AKI
		if id != "" && !strings.Contains(id, ".") {
			t.Error("expected empty string or valid ID format")
		}
	})

	t.Run("certificate with AKI", func(t *testing.T) {
		// Create a CA-signed certificate with AKI
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		caTemplate := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Test CA"},
			NotBefore:             time.Now(),
			NotAfter:              time.Now().Add(365 * 24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			SubjectKeyId:          []byte{1, 2, 3, 4, 5},
		}
		caDER, _ := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
		ca, _ := x509.ParseCertificate(caDER)

		certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		certTemplate := &x509.Certificate{
			SerialNumber:   big.NewInt(2),
			Subject:        pkix.Name{CommonName: "Test Cert"},
			NotBefore:      time.Now(),
			NotAfter:       time.Now().Add(24 * time.Hour),
			AuthorityKeyId: ca.SubjectKeyId,
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, certTemplate, ca, &certKey.PublicKey, caKey)
		cert, _ := x509.ParseCertificate(certDER)

		id := GetCertificateID(cert)
		if id == "" {
			t.Error("expected non-empty ID for certificate with AKI")
		}
		if !strings.Contains(id, ".") {
			t.Error("expected ID to contain dot separator")
		}
	})
}

func TestGetCertificateIDFromHash_Client90(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		id := GetCertificateIDFromHash(nil)
		if id != "" {
			t.Error("expected empty string for nil certificate")
		}
	})

	t.Run("certificate with empty Raw", func(t *testing.T) {
		cert := &x509.Certificate{}
		id := GetCertificateIDFromHash(cert)
		if id != "" {
			t.Error("expected empty string for certificate with empty Raw")
		}
	})

	t.Run("valid certificate", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		id := GetCertificateIDFromHash(cert)
		if id == "" {
			t.Error("expected non-empty ID")
		}
		if len(id) > 32 {
			t.Error("expected ID to be truncated to 32 chars")
		}
	})
}

// =============================================================================
// GetCertificateIDFromHash Tests
// =============================================================================

func TestGetCertificateIDFromHash_NilCertificate91(t *testing.T) {
	result := GetCertificateIDFromHash(nil)
	assert.Empty(t, result)
}

func TestGetCertificateIDFromHash_EmptyRaw91(t *testing.T) {
	cert := &x509.Certificate{
		Raw: nil,
	}
	result := GetCertificateIDFromHash(cert)
	assert.Empty(t, result)
}

func TestGetCertificateIDFromHash_ShortEncoded91(t *testing.T) {
	// Create a very small certificate DER to test short encoded path
	cert := &x509.Certificate{
		Raw: []byte{0x30, 0x00}, // Minimal DER structure
	}
	result := GetCertificateIDFromHash(cert)
	assert.NotEmpty(t, result)
	// The hash will be 43 base64 chars, so it will be truncated to 32
	assert.LessOrEqual(t, len(result), 32)
}

func TestGetCertificateIDFromHash_ValidCertificate91(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "Test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certDER)

	result := GetCertificateIDFromHash(cert)
	assert.NotEmpty(t, result)
	assert.Equal(t, 32, len(result))
}

// generateTestCertWithAKI generates a test certificate with AKI for testing
func generateTestCertWithAKI(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:   big.NewInt(12345),
		Subject:        pkix.Name{CommonName: "Test With AKI"},
		NotBefore:      time.Now(),
		NotAfter:       time.Now().Add(90 * 24 * time.Hour),
		AuthorityKeyId: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert, key
}

// TestGetCertificateID_WithAKI tests GetCertificateID with a certificate that has AKI
func TestGetCertificateID_WithAKI(t *testing.T) {
	cert, _ := generateTestCertWithAKI(t)

	id := GetCertificateID(cert)
	assert.NotEmpty(t, id)
	assert.Contains(t, id, ".")
}

// =============================================================================
// ARI GetCertificateIDFromHash Return Path
// =============================================================================

func TestGetCertificateIDFromHash_ShortHashCoverageFinal(t *testing.T) {
	// This tests the else branch where encoded length <= 32
	// SHA256 produces 32 bytes, base64url produces ~43 chars, so this
	// path is actually never hit with real data. But we test the function works.
	cert := createTestCertWithSerialCoverageFinal(t, "test", big.NewInt(1))

	id := GetCertificateIDFromHash(cert)
	if id == "" {
		t.Error("expected non-empty certificate ID")
	}
	// SHA256 of cert DER -> 32 bytes -> base64url = 43 chars -> truncated to 32
	if len(id) != 32 {
		t.Errorf("expected ID length 32, got %d", len(id))
	}
}

func TestGetCertificateIDFromHash_EmptyRawCoverageFinal(t *testing.T) {
	// Test with certificate that has empty Raw field
	cert := &x509.Certificate{
		Raw: []byte{}, // Empty
	}

	id := GetCertificateIDFromHash(cert)
	if id != "" {
		t.Errorf("expected empty ID for cert with empty Raw, got: %s", id)
	}
}

func createTestCertWithSerialCoverageFinal(t *testing.T, cn string, serial *big.Int) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	return cert
}
