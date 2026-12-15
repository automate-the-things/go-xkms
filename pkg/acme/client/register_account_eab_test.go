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

package client

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type eabTestJWS struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// eabRequiredServer is an ACME server that registers an account only with
// an external account binding for kid signed by hmacKey (RFC 8555 §7.3.4).
func eabRequiredServer(t *testing.T, kid string, hmacKey []byte) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	problem := func(w http.ResponseWriter, typ string) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"type": "urn:ietf:params:acme:error:" + typ, "detail": typ})
	}
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-"+time.Now().String())
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":   server.URL + "/new-nonce",
				"newAccount": server.URL + "/new-account",
				"newOrder":   server.URL + "/new-order",
				"meta":       map[string]any{"externalAccountRequired": true},
			})
		case "/new-nonce":
		case "/new-account":
			var outer eabTestJWS
			if err := json.NewDecoder(r.Body).Decode(&outer); err != nil {
				problem(w, "malformed")
				return
			}
			payload, err := base64.RawURLEncoding.DecodeString(outer.Payload)
			if err != nil {
				problem(w, "malformed")
				return
			}
			var req struct {
				EAB *eabTestJWS `json:"externalAccountBinding"`
			}
			if err := json.Unmarshal(payload, &req); err != nil {
				problem(w, "malformed")
				return
			}
			if req.EAB == nil {
				problem(w, "externalAccountRequired")
				return
			}
			protected, err := base64.RawURLEncoding.DecodeString(req.EAB.Protected)
			if err != nil {
				problem(w, "malformed")
				return
			}
			var header struct {
				KID string `json:"kid"`
			}
			_ = json.Unmarshal(protected, &header)
			mac := hmac.New(sha256.New, hmacKey)
			mac.Write([]byte(req.EAB.Protected + "." + req.EAB.Payload))
			sig, _ := base64.RawURLEncoding.DecodeString(req.EAB.Signature)
			if header.KID != kid || !hmac.Equal(sig, mac.Sum(nil)) {
				problem(w, "unauthorized")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", server.URL+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func eabTestClient(t *testing.T, server *httptest.Server, kid string, hmacKey []byte) (*Client, error) {
	t.Helper()
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	config := DefaultConfig()
	config.DirectoryURL = server.URL + "/directory"
	config.TrustedRoots = []string{string(rootPEM)}
	return NewClient(&Params{
		AccountSigner: renewTestKey(t),
		Config:        config,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Storage:       newMockStorage(),
		EABKeyID:      kid,
		EABHMACKey:    hmacKey,
	})
}

// TestClient_RegisterAccount_ExternalAccountBinding: against a server that
// requires an external account binding, registration succeeds with the
// key ID and HMAC key and fails without them or with the wrong key.
func TestClient_RegisterAccount_ExternalAccountBinding(t *testing.T) {
	kid := "kid-endorse"
	hmacKey := []byte("0123456789abcdef0123456789abcdef")
	server := eabRequiredServer(t, kid, hmacKey)

	t.Run("with credentials", func(t *testing.T) {
		client, err := eabTestClient(t, server, kid, hmacKey)
		if err != nil {
			t.Fatal(err)
		}
		account, err := client.RegisterAccount()
		if err != nil {
			t.Fatalf("registration with EAB failed: %v", err)
		}
		if account.Status != "valid" {
			t.Fatalf("account status %q", account.Status)
		}
	})
	t.Run("without credentials", func(t *testing.T) {
		client, err := eabTestClient(t, server, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.RegisterAccount(); err == nil {
			t.Fatal("registration without EAB succeeded")
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		client, err := eabTestClient(t, server, kid, []byte("another-key-another-key-another!!"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.RegisterAccount(); err == nil {
			t.Fatal("registration with a wrong EAB key succeeded")
		}
	})
	t.Run("key ID without key", func(t *testing.T) {
		if _, err := eabTestClient(t, server, kid, nil); err == nil {
			t.Fatal("NewClient accepted an EAB key ID without an HMAC key")
		}
	})
}

// TestClient_EABKeyWipedWhenBindingEnds: the client holds its own copy of
// the external account binding HMAC key and zeroes it once the account
// binding is done (registration succeeded) or at Close, whichever comes
// first; the caller's slice is never touched.
func TestClient_EABKeyWipedWhenBindingEnds(t *testing.T) {
	kid := "kid-endorse"
	hmacKey := []byte("0123456789abcdef0123456789abcdef")
	server := eabRequiredServer(t, kid, hmacKey)
	zeroed := func(b []byte) bool { return len(b) > 0 && bytes.Equal(b, make([]byte, len(b))) }

	t.Run("caller slice is not the client copy", func(t *testing.T) {
		callerKey := bytes.Clone(hmacKey)
		client, err := eabTestClient(t, server, kid, callerKey)
		if err != nil {
			t.Fatal(err)
		}
		held := client.eab.Key
		if &held[0] == &callerKey[0] {
			t.Fatal("NewClient kept the caller's slice instead of a copy")
		}
		if _, err := client.RegisterAccount(); err != nil {
			t.Fatalf("registration with EAB failed: %v", err)
		}
		if !bytes.Equal(callerKey, hmacKey) {
			t.Fatal("registration changed the caller's key bytes")
		}
	})
	t.Run("wiped when registration succeeds", func(t *testing.T) {
		client, err := eabTestClient(t, server, kid, bytes.Clone(hmacKey))
		if err != nil {
			t.Fatal(err)
		}
		held := client.eab.Key
		if _, err := client.RegisterAccount(); err != nil {
			t.Fatalf("registration with EAB failed: %v", err)
		}
		if !zeroed(held) {
			t.Fatal("the EAB key is not zeroed after a successful registration")
		}
		if client.eab != nil {
			t.Fatal("the client still holds the external account binding after registration")
		}
	})
	t.Run("wiped at Close after a failed registration", func(t *testing.T) {
		client, err := eabTestClient(t, server, kid, []byte("another-key-another-key-another!!"))
		if err != nil {
			t.Fatal(err)
		}
		held := client.eab.Key
		if _, err := client.RegisterAccount(); err == nil {
			t.Fatal("registration with a wrong EAB key succeeded")
		}
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		if !zeroed(held) {
			t.Fatal("the EAB key is not zeroed at Close after a failed registration")
		}
	})
	t.Run("wiped at Close without registration", func(t *testing.T) {
		client, err := eabTestClient(t, server, kid, bytes.Clone(hmacKey))
		if err != nil {
			t.Fatal(err)
		}
		held := client.eab.Key
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		if !zeroed(held) {
			t.Fatal("the EAB key is not zeroed at Close")
		}
	})
}
