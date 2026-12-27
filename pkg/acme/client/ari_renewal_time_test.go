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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// ShouldRenewAt ARI Debug Path
// =============================================================================

func TestShouldRenewAt_ARINotAvailableCoverage90(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			// No renewalInfo in directory (ARI not supported)
			dir := map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
			}
			_ = json.NewEncoder(w).Encode(dir)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client := createTestClientWithLoggerCoverage90(server.URL + "/directory")

	cert := createTestCertificateCoverage90()
	ctx := context.Background()

	// Should fall back to certificate-based calculation
	renewAt, err := client.ShouldRenewAt(ctx, cert, 0.3)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if renewAt.IsZero() {
		t.Error("expected non-zero renewal time")
	}
}

func createTestCertificateCoverage90() *x509.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "test.example.com",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certDER)
	return cert
}

// =============================================================================
// ARI Tests (ari.go)
// =============================================================================

func TestComputeRenewalTime_Client90(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		result := ComputeRenewalTime(nil, 0.3)
		if !result.IsZero() {
			t.Error("expected zero time for nil certificate")
		}
	})

	t.Run("zero threshold defaults to 0.3", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		result := ComputeRenewalTime(cert, 0)
		if result.IsZero() {
			t.Error("expected non-zero time")
		}
	})

	t.Run("threshold >= 1 defaults to 0.3", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		result := ComputeRenewalTime(cert, 1.5)
		if result.IsZero() {
			t.Error("expected non-zero time")
		}
	})

	t.Run("valid threshold", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		result := ComputeRenewalTime(cert, 0.5)
		// The renewal time should be between NotBefore and NotAfter
		if result.Before(cert.NotBefore) || result.After(cert.NotAfter) {
			t.Error("renewal time should be within certificate validity")
		}
	})
}

func TestNeedsRenewal_Client90(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		if NeedsRenewal(nil, 0.3) {
			t.Error("expected false for nil certificate")
		}
	})

	t.Run("certificate not needing renewal", func(t *testing.T) {
		// Create a certificate valid for 1 year
		cert := createCov90TestCert(t, "Test")
		// With 0.3 threshold, should not need renewal yet
		if NeedsRenewal(cert, 0.3) {
			t.Error("expected false for fresh certificate")
		}
	})
}

func TestDaysUntilExpiry_Client90(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		if DaysUntilExpiry(nil) != 0 {
			t.Error("expected 0 for nil certificate")
		}
	})

	t.Run("valid certificate", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		days := DaysUntilExpiry(cert)
		// Certificate is valid for 365 days
		if days < 364 || days > 366 {
			t.Errorf("expected ~365 days, got %d", days)
		}
	})
}

// =============================================================================
// ShouldRenewAt Tests
// =============================================================================

func TestShouldRenewAt_NilCertificate91(t *testing.T) {
	client := &Client{
		logger: slog.Default(),
	}

	ctx := context.Background()
	renewTime, err := client.ShouldRenewAt(ctx, nil, 0.3)

	assert.Error(t, err)
	assert.True(t, renewTime.IsZero())
	assert.ErrorIs(t, err, ErrInvalidCertificate)
}

func TestShouldRenewAt_CertBasedFallback91(t *testing.T) {
	// Create a test server that doesn't support ARI (no renewalInfo endpoint)
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				// No renewalInfo - ARI not supported
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	// Create a test certificate
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certDER)

	client := &Client{
		config:     &Config{DirectoryURL: server.URL + "/directory"},
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}

	ctx := context.Background()
	renewTime, err := client.ShouldRenewAt(ctx, cert, 0.3)

	// Should succeed using certificate-based fallback calculation
	assert.NoError(t, err)
	assert.False(t, renewTime.IsZero())
}

// =============================================================================
// ARI Function Tests
// =============================================================================

func TestComputeRenewalTime_Coverage91(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		result := ComputeRenewalTime(nil, 0.3)
		if !result.IsZero() {
			t.Error("expected zero time for nil certificate")
		}
	})

	t.Run("default threshold", func(t *testing.T) {
		cert := createCov91TestCert(t, "Test", 90*24*time.Hour)
		result := ComputeRenewalTime(cert, 0)

		// With 0 threshold, should default to 0.3 (30% remaining)
		expectedRemaining := time.Duration(90*24*time.Hour) * 30 / 100
		expectedRenewAt := cert.NotAfter.Add(-expectedRemaining)

		diff := result.Sub(expectedRenewAt)
		if diff < -time.Minute || diff > time.Minute {
			t.Errorf("unexpected renewal time, expected around %v, got %v", expectedRenewAt, result)
		}
	})

	t.Run("negative threshold", func(t *testing.T) {
		cert := createCov91TestCert(t, "Test", 90*24*time.Hour)
		result := ComputeRenewalTime(cert, -0.5)

		// Should default to 0.3
		expectedRemaining := time.Duration(90*24*time.Hour) * 30 / 100
		expectedRenewAt := cert.NotAfter.Add(-expectedRemaining)

		diff := result.Sub(expectedRenewAt)
		if diff < -time.Minute || diff > time.Minute {
			t.Errorf("unexpected renewal time for negative threshold")
		}
	})

	t.Run("threshold >= 1", func(t *testing.T) {
		cert := createCov91TestCert(t, "Test", 90*24*time.Hour)
		result := ComputeRenewalTime(cert, 1.5)

		// Should default to 0.3
		expectedRemaining := time.Duration(90*24*time.Hour) * 30 / 100
		expectedRenewAt := cert.NotAfter.Add(-expectedRemaining)

		diff := result.Sub(expectedRenewAt)
		if diff < -time.Minute || diff > time.Minute {
			t.Errorf("unexpected renewal time for threshold >= 1")
		}
	})

	t.Run("valid threshold", func(t *testing.T) {
		cert := createCov91TestCert(t, "Test", 90*24*time.Hour)
		threshold := 0.5
		result := ComputeRenewalTime(cert, threshold)

		expectedRemaining := time.Duration(90*24*time.Hour) * 50 / 100
		expectedRenewAt := cert.NotAfter.Add(-expectedRemaining)

		diff := result.Sub(expectedRenewAt)
		if diff < -time.Minute || diff > time.Minute {
			t.Errorf("unexpected renewal time, expected around %v, got %v", expectedRenewAt, result)
		}
	})
}

func TestNeedsRenewal_Coverage91(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		result := NeedsRenewal(nil, 0.3)
		if result {
			t.Error("expected false for nil certificate")
		}
	})

	t.Run("certificate does not need renewal", func(t *testing.T) {
		cert := createCov91TestCert(t, "Fresh Cert", 90*24*time.Hour)
		result := NeedsRenewal(cert, 0.3)

		if result {
			t.Error("expected false for fresh certificate")
		}
	})

	t.Run("certificate needs renewal", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "Expiring Cert"},
			NotBefore:    time.Now().Add(-23 * time.Hour),
			NotAfter:     time.Now().Add(1 * time.Hour),
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		cert, _ := x509.ParseCertificate(certDER)

		result := NeedsRenewal(cert, 0.3)
		if !result {
			t.Error("expected true for expiring certificate")
		}
	})
}

func TestDaysUntilExpiry_Coverage91(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		result := DaysUntilExpiry(nil)
		if result != 0 {
			t.Errorf("expected 0 for nil certificate, got %d", result)
		}
	})

	t.Run("expired certificate", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "Expired Cert"},
			NotBefore:    time.Now().Add(-48 * time.Hour),
			NotAfter:     time.Now().Add(-24 * time.Hour),
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		cert, _ := x509.ParseCertificate(certDER)

		result := DaysUntilExpiry(cert)
		if result != 0 {
			t.Errorf("expected 0 for expired certificate, got %d", result)
		}
	})

	t.Run("valid certificate", func(t *testing.T) {
		cert := createCov91TestCert(t, "Valid Cert", 30*24*time.Hour)

		result := DaysUntilExpiry(cert)
		if result < 29 || result > 31 {
			t.Errorf("expected ~30 days until expiry, got %d", result)
		}
	})
}

func TestIsExpired_Coverage91(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		if !IsExpired(nil) {
			t.Error("expected true for nil certificate")
		}
	})

	t.Run("expired certificate", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "Expired"},
			NotBefore:    time.Now().Add(-48 * time.Hour),
			NotAfter:     time.Now().Add(-1 * time.Hour),
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		cert, _ := x509.ParseCertificate(certDER)

		if !IsExpired(cert) {
			t.Error("expected true for expired certificate")
		}
	})

	t.Run("valid certificate", func(t *testing.T) {
		cert := createCov91TestCert(t, "Valid", 30*24*time.Hour)
		if IsExpired(cert) {
			t.Error("expected false for valid certificate")
		}
	})
}

func TestIsNotYetValid_Coverage91(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		if !IsNotYetValid(nil) {
			t.Error("expected true for nil certificate")
		}
	})

	t.Run("future certificate", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "Future"},
			NotBefore:    time.Now().Add(24 * time.Hour),
			NotAfter:     time.Now().Add(48 * time.Hour),
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		cert, _ := x509.ParseCertificate(certDER)

		if !IsNotYetValid(cert) {
			t.Error("expected true for future certificate")
		}
	})

	t.Run("valid certificate", func(t *testing.T) {
		cert := createCov91TestCert(t, "Valid", 30*24*time.Hour)
		if IsNotYetValid(cert) {
			t.Error("expected false for valid certificate")
		}
	})
}

// TestShouldRenewAt_WithARI tests ShouldRenewAt with ARI available
func TestShouldRenewAt_WithARI(t *testing.T) {
	startTime := time.Now().Add(24 * time.Hour)
	endTime := time.Now().Add(48 * time.Hour)

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/directory":
			json.NewEncoder(w).Encode(map[string]interface{}{
				"newNonce":    server.URL + "/new-nonce",
				"newAccount":  server.URL + "/new-account",
				"newOrder":    server.URL + "/new-order",
				"renewalInfo": server.URL + "/renewalInfo",
			})
		default:
			// Return renewal info for any certificate ID
			if len(r.URL.Path) > 12 && r.URL.Path[:12] == "/renewalInfo" {
				json.NewEncoder(w).Encode(map[string]interface{}{
					"suggestedWindow": map[string]string{
						"start": startTime.Format(time.RFC3339),
						"end":   endTime.Format(time.RFC3339),
					},
				})
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	client := &Client{
		config:        &Config{DirectoryURL: server.URL + "/directory", Timeout: 30 * time.Second},
		httpClient:    server.Client(),
		logger:        slog.Default(),
		accountSigner: key,
	}

	// Create certificate with AKI
	template := &x509.Certificate{
		SerialNumber:   big.NewInt(12345),
		Subject:        pkix.Name{CommonName: "Test"},
		NotBefore:      time.Now(),
		NotAfter:       time.Now().Add(90 * 24 * time.Hour),
		AuthorityKeyId: []byte{0x01, 0x02, 0x03, 0x04, 0x05},
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certDER)

	renewAt, err := client.ShouldRenewAt(context.Background(), cert, 0.3)
	require.NoError(t, err)
	assert.False(t, renewAt.IsZero())
}
