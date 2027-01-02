//go:build vault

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

package xkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	FactoryConfigs[BackendVault] = func(c map[string]interface{}) (interface{}, error) { return vaultFactoryConfig(c) }
	cloudFactoryCases = append(cloudFactoryCases, cloudFactoryCase{
		backend:  BackendVault,
		settings: map[string]interface{}{"address": "https://vault.example.com:8200"},
		secrets:  []string{"token"},
		build: func(settings map[string]interface{}) (cloudFactoryConfig, error) {
			cfg, err := vaultFactoryConfig(settings)
			if err != nil {
				return cloudFactoryConfig{}, err
			}
			return cloudFactoryConfig{validate: cfg.Validate, keyStorage: cfg.KeyStorage, certStorage: cfg.CertStorage}, nil
		},
	})
}

// A config vault.NewBackend rejects yields a nil interface, not one holding a
// nil pointer.
func TestNewVaultKeyProvider_InvalidConfigReturnsNil(t *testing.T) {
	kp, err := newVaultKeyProvider(map[string]interface{}{})
	require.Error(t, err)
	require.True(t, kp == nil, "the factory must return a nil KeyProvider, got %#v", kp)
}

// newTransitP256 serves the part of Vault's Transit API that creating, listing,
// reading and signing with the P-256 key name uses, and returns its base URL.
// The key exists once it was created; until then the list is empty.
func newTransitP256(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	public := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	// Vault answers a list or read that finds nothing with an empty error list.
	refuse := func(w http.ResponseWriter, code int, messages ...string) {
		w.WriteHeader(code)
		if err := json.NewEncoder(w).Encode(map[string]interface{}{"errors": append([]string{}, messages...)}); err != nil {
			t.Errorf("write Transit response: %v", err)
		}
	}

	var created atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := map[string]interface{}{}
		if r.URL.Path == "/v1/transit/keys/"+name && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
			created.Store(true)
		}
		switch {
		case !created.Load() && strings.HasPrefix(r.URL.Path, "/v1/transit/sign/"):
			refuse(w, http.StatusBadRequest, "signing key not found")
			return
		case !created.Load():
			refuse(w, http.StatusNotFound)
			return
		case r.URL.Path == "/v1/transit/keys":
			data["keys"] = []string{name}
		case strings.HasPrefix(r.URL.Path, "/v1/transit/keys/"):
			data["type"] = "ecdsa-p256"
			data["latest_version"] = 1
			data["keys"] = map[string]interface{}{"1": map[string]interface{}{"public_key": public}}
		case strings.HasPrefix(r.URL.Path, "/v1/transit/sign/"):
			var body struct {
				Input []byte `json:"input"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			signature, err := ecdsa.SignASN1(rand.Reader, key, body.Input)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			data["signature"] = "vault:v1:" + base64.StdEncoding.EncodeToString(signature)
		default:
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]interface{}{"data": data}); err != nil {
			t.Errorf("write Transit response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// TestAutoInitialize_VaultGeneratesAndSigns proves a key generated on Vault,
// which returns only the public key, signs through AutoInitialize, both with
// the generated key and with the audited handle Signer returns.
func TestAutoInitialize_VaultGeneratesAndSigns(t *testing.T) {
	ctx := context.Background()
	Reset()
	t.Cleanup(Reset)
	rec := &audittest.Recorder{}
	require.NoError(t, AutoInitialize(&AutoConfig{
		KeyUseAudit:    rec,
		Datastore:      storage.New(),
		DefaultBackend: string(BackendVault),
		BackendConfigs: map[BackendType]map[string]interface{}{
			BackendVault: {"address": newTransitP256(t, "autoinit"), "token": testSecret(t, "test-token"), "mount_path": "transit"},
		},
	}))

	attrs := &types.KeyAttributes{
		CN:            "autoinit",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreVault,
		Hash:          crypto.SHA256,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	key, err := GenerateKeyWithBackend(ctx, string(BackendVault), attrs)
	require.NoError(t, err)
	generated, ok := key.(crypto.Signer)
	require.True(t, ok, "generated key must sign, got %T", key)
	handle, err := Signer(ctx, attrs)
	require.NoError(t, err)

	digest := sha256.Sum256([]byte("signed through AutoInitialize"))
	for name, signer := range map[string]crypto.Signer{"generated key": generated, "audited handle": handle} {
		public, ok := signer.Public().(*ecdsa.PublicKey)
		require.True(t, ok, "%s: public key must be ECDSA, got %T", name, signer.Public())
		signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		require.NoError(t, err, name)
		require.True(t, ecdsa.VerifyASN1(public, digest[:], signature), "%s: signature must verify", name)
	}
	require.NotEmpty(t, rec.Events(), "the handle's signature must be audited")
}
