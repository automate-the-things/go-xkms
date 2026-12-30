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

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

// publicKeyPEMForTest PEM-encodes pub as a PKIX public key, as GetKey
// returns it.
func publicKeyPEMForTest(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// runGetKeyForTest runs the key get path against a client that returns resp
// and returns what it printed in format.
func runGetKeyForTest(t *testing.T, format string, resp *client.GetKeyResponse) string {
	t.Helper()
	mockClient := &mockKeyClient{getKeyResp: resp}
	buf := new(bytes.Buffer)
	cfg := &Config{
		Backend: "software",
		ClientFactory: func(cfg *Config) (client.Client, error) {
			return mockClient, nil
		},
	}
	getKey(cfg, NewPrinter(format, buf), resp.KeyID)
	return buf.String()
}

// TestGetKey_P256NamesAlgorithm is #2257: `xkmsctl key get` on a P-256 key
// printed "Algorithm: 0". The server's response names the algorithm
// ("ECDSA") and carries the public key; the REST transport carries no curve
// field, so the curve comes from the public key.
func TestGetKey_P256NamesAlgorithm(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	pemText := publicKeyPEMForTest(t, &priv.PublicKey)

	tests := []struct {
		name string
		resp *client.GetKeyResponse
	}{
		{"public key, no curve field (REST)", &client.GetKeyResponse{
			KeyInfo:      client.KeyInfo{KeyID: "p256", KeyType: "signing", Algorithm: "ECDSA", Backend: "software"},
			PublicKeyPEM: pemText,
		}},
		{"curve field, no public key", &client.GetKeyResponse{
			KeyInfo: client.KeyInfo{KeyID: "p256", KeyType: "signing", Algorithm: "ECDSA", Curve: "P-256", Backend: "software"},
		}},
		{"public key, no algorithm name", &client.GetKeyResponse{
			KeyInfo:      client.KeyInfo{KeyID: "p256", KeyType: "signing", Backend: "software"},
			PublicKeyPEM: pemText,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := runGetKeyForTest(t, "text", tt.resp)
			if !strings.Contains(out, "Algorithm: ECDSA\n") {
				t.Errorf("key get output does not name ECDSA:\n%s", out)
			}
			if !strings.Contains(out, "ECC Curve:") || !strings.Contains(out, "P-256") {
				t.Errorf("key get output does not name the P-256 curve:\n%s", out)
			}
			if strings.Contains(out, "Algorithm: 0") {
				t.Errorf("key get output prints the numeric zero algorithm:\n%s", out)
			}
		})
	}
}

// TestGetKey_JSONNamesAlgorithm: the JSON output names the algorithm rather
// than printing x509.PublicKeyAlgorithm's number.
func TestGetKey_JSONNamesAlgorithm(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	out := runGetKeyForTest(t, "json", &client.GetKeyResponse{
		KeyInfo:      client.KeyInfo{KeyID: "p256", KeyType: "signing", Algorithm: "ECDSA"},
		PublicKeyPEM: publicKeyPEMForTest(t, &priv.PublicKey),
	})
	var result map[string]any
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("unmarshal %q: %v", out, err)
	}
	if result["algorithm"] != "ECDSA" {
		t.Errorf("algorithm = %v, want ECDSA", result["algorithm"])
	}
	if _, ok := result["ecc_curve"]; !ok {
		t.Errorf("ecc_curve missing from %v", result)
	}
}

// TestKeyAttributesFromGetKey covers the other algorithms and the fallbacks.
func TestKeyAttributesFromGetKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}

	tests := []struct {
		name       string
		resp       *client.GetKeyResponse
		wantAlgo   string
		wantRSA    int
		wantCurve  string
		wantSymAlg string
	}{
		{"RSA from public key", &client.GetKeyResponse{
			KeyInfo:      client.KeyInfo{KeyID: "k", Algorithm: "RSA"},
			PublicKeyPEM: publicKeyPEMForTest(t, &rsaKey.PublicKey),
		}, "RSA", 2048, "", ""},
		{"RSA from fields", &client.GetKeyResponse{
			KeyInfo: client.KeyInfo{KeyID: "k", Algorithm: "rsa", KeySize: 3072},
		}, "RSA", 3072, "", ""},
		{"Ed25519 from public key", &client.GetKeyResponse{
			KeyInfo:      client.KeyInfo{KeyID: "k"},
			PublicKeyPEM: publicKeyPEMForTest(t, edPub),
		}, "Ed25519", 0, "", ""},
		{"unparseable public key falls back to the fields", &client.GetKeyResponse{
			KeyInfo:      client.KeyInfo{KeyID: "k", Algorithm: "ECDSA", Curve: "P-384"},
			PublicKeyPEM: "not a pem block",
		}, "ECDSA", 0, "P-384", ""},
		{"symmetric", &client.GetKeyResponse{
			KeyInfo: client.KeyInfo{KeyID: "k", Algorithm: "aes256-gcm"},
		}, "aes256-gcm", 0, "", "aes256-gcm"},
		{"nothing known", &client.GetKeyResponse{
			KeyInfo: client.KeyInfo{KeyID: "k"},
		}, "unknown", 0, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attrs := keyAttributesFromGetKey(tt.resp)
			if got := keyAlgorithmName(attrs); got != tt.wantAlgo {
				t.Errorf("algorithm = %q, want %q", got, tt.wantAlgo)
			}
			gotRSA := 0
			if attrs.RSAAttributes != nil {
				gotRSA = attrs.RSAAttributes.KeySize
			}
			if gotRSA != tt.wantRSA {
				t.Errorf("RSA size = %d, want %d", gotRSA, tt.wantRSA)
			}
			gotCurve := ""
			if attrs.ECCAttributes != nil {
				gotCurve = attrs.ECCAttributes.Curve.Params().Name
			}
			if gotCurve != tt.wantCurve {
				t.Errorf("curve = %q, want %q", gotCurve, tt.wantCurve)
			}
			if string(attrs.SymmetricAlgorithm) != tt.wantSymAlg {
				t.Errorf("symmetric algorithm = %q, want %q", attrs.SymmetricAlgorithm, tt.wantSymAlg)
			}
		})
	}
}
