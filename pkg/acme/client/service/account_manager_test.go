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

package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func validAccountConfig() *AccountConfig {
	return &AccountConfig{
		DirectoryURL: "https://ca.example.com/directory",
		Email:        "admin@example.com",
		Key: &KeyConfig{
			Algorithm: "ECDSA",
			Store:     "software",
			ECC:       &ECCConfig{Curve: "P-256"},
		},
	}
}

func testConfig() *Config {
	return &Config{
		Accounts:     make(map[string]*AccountConfig),
		Certificates: make(map[string]*CertificateSpec),
	}
}

// TestNewAccountManager verifies the constructor returns a non-nil AccountManager
// with an empty configuration.
func TestNewAccountManager(t *testing.T) {
	cfg := testConfig()
	am := NewAccountManager(cfg, testLogger())
	require.NotNil(t, am)

	accounts := am.List()
	assert.Empty(t, accounts)
}

// TestAccountManager_Add_Success verifies that adding a valid account succeeds
// and the account can be retrieved afterward.
func TestAccountManager_Add_Success(t *testing.T) {
	cfg := testConfig()
	am := NewAccountManager(cfg, testLogger())
	ctx := context.Background()

	acctCfg := validAccountConfig()
	err := am.Add(ctx, "production", acctCfg)
	require.NoError(t, err)

	got, err := am.Get("production")
	require.NoError(t, err)
	assert.Equal(t, acctCfg, got)
}

// TestAccountManager_Add_AlreadyExists verifies that adding an account with
// a duplicate name returns ErrAccountAlreadyExists.
func TestAccountManager_Add_AlreadyExists(t *testing.T) {
	cfg := testConfig()
	am := NewAccountManager(cfg, testLogger())
	ctx := context.Background()

	err := am.Add(ctx, "production", validAccountConfig())
	require.NoError(t, err)

	err = am.Add(ctx, "production", validAccountConfig())
	var target ErrAccountAlreadyExists
	require.True(t, errors.As(err, &target))
	assert.Equal(t, "production", target.Name)
}

// TestAccountManager_Add_InvalidConfig_NilConfig verifies that adding a nil
// account config returns ErrInvalidAccountConfig.
func TestAccountManager_Add_InvalidConfig_NilConfig(t *testing.T) {
	cfg := testConfig()
	am := NewAccountManager(cfg, testLogger())
	ctx := context.Background()

	err := am.Add(ctx, "nil-account", nil)
	var target ErrInvalidAccountConfig
	require.True(t, errors.As(err, &target))
	assert.Contains(t, target.Reason, "nil")
}

// TestAccountManager_Remove_NotFound verifies that removing a non-existent
// account returns ErrAccountNotFound.
func TestAccountManager_Remove_NotFound(t *testing.T) {
	cfg := testConfig()
	am := NewAccountManager(cfg, testLogger())
	ctx := context.Background()

	err := am.Remove(ctx, "nonexistent")
	var target ErrAccountNotFound
	require.True(t, errors.As(err, &target))
	assert.Equal(t, "nonexistent", target.Name)
}

// TestAccountManager_Remove_ReferencedByCert verifies that an account referenced
// by a certificate spec cannot be removed.
func TestAccountManager_Remove_ReferencedByCert(t *testing.T) {
	cfg := testConfig()
	cfg.Certificates["web-cert"] = &CertificateSpec{
		Account: "production",
	}
	am := NewAccountManager(cfg, testLogger())
	ctx := context.Background()

	err := am.Add(ctx, "production", validAccountConfig())
	require.NoError(t, err)

	err = am.Remove(ctx, "production")
	var target ErrInvalidAccountConfig
	require.True(t, errors.As(err, &target))
	assert.Contains(t, target.Reason, "referenced by certificate specs")
}

// TestAccountManager_Get_NotFound verifies that Get returns ErrAccountNotFound
// for a non-existent account name.
func TestAccountManager_Get_NotFound(t *testing.T) {
	cfg := testConfig()
	am := NewAccountManager(cfg, testLogger())

	_, err := am.Get("ghost")
	var target ErrAccountNotFound
	require.True(t, errors.As(err, &target))
	assert.Equal(t, "ghost", target.Name)
}

// TestAccountManager_List_Multiple verifies that List returns all added accounts.
func TestAccountManager_List_Multiple(t *testing.T) {
	cfg := testConfig()
	am := NewAccountManager(cfg, testLogger())
	ctx := context.Background()

	err := am.Add(ctx, "alpha", validAccountConfig())
	require.NoError(t, err)

	betaCfg := validAccountConfig()
	betaCfg.Email = "beta@example.com"
	err = am.Add(ctx, "beta", betaCfg)
	require.NoError(t, err)

	accounts := am.List()
	assert.Len(t, accounts, 2)
	assert.Contains(t, accounts, "alpha")
	assert.Contains(t, accounts, "beta")
}

const (
	eabTestAccount = "bound"
	eabTestKeyID   = "kid-4089"
)

// eabTestKey returns an HMAC key whose encoding needs both padding and a
// character that differs between the base64url and the base64 alphabet.
func eabTestKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0xff - i)
	}
	return key
}

// eabJWS is a flattened JWS: the newAccount request and the external account
// binding inside it both have this form.
type eabJWS struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// eabDirectory is an ACME server that registers every account and keeps the
// newAccount requests it was sent.
type eabDirectory struct {
	*httptest.Server
	mu       sync.Mutex
	hits     int
	accounts []eabJWS
}

func newEABDirectory(t *testing.T) *eabDirectory {
	t.Helper()
	d := &eabDirectory{}
	d.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.hits++
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", d.hits))
		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   d.URL + "/new-nonce",
				"newAccount": d.URL + "/new-account",
				"newOrder":   d.URL + "/new-order",
			})
		case "/new-nonce":
		case "/new-account":
			var request eabJWS
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				http.Error(w, "malformed", http.StatusBadRequest)
				return
			}
			d.accounts = append(d.accounts, request)
			w.Header().Set("Location", d.URL+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "valid"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(d.Close)
	return d
}

func (d *eabDirectory) requests() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.hits
}

// newAccount returns the single newAccount request the server was sent.
func (d *eabDirectory) newAccount(t *testing.T) eabJWS {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	require.Len(t, d.accounts, 1, "newAccount requests")
	return d.accounts[0]
}

func decodeJWSPart(t *testing.T, part string, into any) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(part)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, into))
}

// sentBinding returns the external account binding of a newAccount request,
// or nil when the request carries none.
func sentBinding(t *testing.T, request eabJWS) *eabJWS {
	t.Helper()
	var payload struct {
		EAB *eabJWS `json:"externalAccountBinding"`
	}
	decodeJWSPart(t, request.Payload, &payload)
	return payload.EAB
}

// eabTestConfig is a configuration with one account that registers at
// directory with the given binding.
func eabTestConfig(t *testing.T, directory string, eab *EABConfig) *Config {
	t.Helper()
	cfg := testConfig()
	cfg.Storage = StorageConfig{Backend: "local", Options: map[string]interface{}{"path": t.TempDir()}}
	acct := validAccountConfig()
	acct.DirectoryURL = directory
	acct.EAB = eab
	cfg.Accounts[eabTestAccount] = acct
	return cfg
}

// assertNoEABKey fails when text holds the configured key, a part of it, or
// the decoded key in a form a log or an error would print it in.
func assertNoEABKey(t *testing.T, text, configured string, key []byte) {
	t.Helper()
	const part = 6
	for i := 0; i+part <= len(configured); i++ {
		if strings.Contains(text, configured[i:i+part]) {
			t.Fatalf("the output holds a part of the configured key, at offset %d", i)
		}
	}
	if len(key) == 0 {
		return
	}
	// A []byte logged with %v or slog.Any prints as decimal numbers.
	decimal := make([]string, len(key))
	for i, b := range key {
		decimal[i] = strconv.Itoa(int(b))
	}
	for form, value := range map[string]string{
		"raw":     string(key),
		"hex":     hex.EncodeToString(key),
		"base64":  base64.RawStdEncoding.EncodeToString(key),
		"decimal": strings.Join(decimal, " "),
	} {
		if strings.Contains(text, value) {
			t.Fatalf("the output holds the decoded key (%s)", form)
		}
	}
}

// TestAccountManager_Client_SendsExternalAccountBinding: registering an
// account configured with an external account binding sends the binding the
// server issued (RFC 8555 section 7.3.4), and the key reaches no log line.
func TestAccountManager_Client_SendsExternalAccountBinding(t *testing.T) {
	key := eabTestKey()
	for name, encoding := range map[string]*base64.Encoding{
		"without padding": base64.RawURLEncoding,
		"with padding":    base64.URLEncoding,
	} {
		t.Run(name, func(t *testing.T) {
			server := newEABDirectory(t)
			configured := encoding.EncodeToString(key)
			cfg := eabTestConfig(t, server.URL+"/directory", &EABConfig{KID: eabTestKeyID, HMACKey: configured})
			require.NoError(t, cfg.Validate())
			var logs bytes.Buffer
			am := NewAccountManager(cfg, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

			c, err := am.Client(context.Background(), eabTestAccount)
			require.NoError(t, err)
			_, err = c.RegisterAccount()
			require.NoError(t, err)

			request := server.newAccount(t)
			binding := sentBinding(t, request)
			require.NotNil(t, binding, "newAccount carries no externalAccountBinding")

			var header struct {
				Alg string `json:"alg"`
				KID string `json:"kid"`
				URL string `json:"url"`
			}
			decodeJWSPart(t, binding.Protected, &header)
			assert.Equal(t, "HS256", header.Alg)
			assert.Equal(t, eabTestKeyID, header.KID)
			assert.Equal(t, server.URL+"/new-account", header.URL)

			mac := hmac.New(sha256.New, key)
			mac.Write([]byte(binding.Protected + "." + binding.Payload))
			signature, err := base64.RawURLEncoding.DecodeString(binding.Signature)
			require.NoError(t, err)
			assert.True(t, hmac.Equal(mac.Sum(nil), signature), "the binding's MAC is not made with the configured key")

			// The binding covers the key that signs the request.
			var outer struct {
				JWK map[string]string `json:"jwk"`
			}
			decodeJWSPart(t, request.Protected, &outer)
			var bound map[string]string
			decodeJWSPart(t, binding.Payload, &bound)
			require.NotEmpty(t, bound)
			assert.Equal(t, outer.JWK, bound)

			require.Contains(t, logs.String(), "registering ACME account")
			assertNoEABKey(t, logs.String(), configured, key)
		})
	}
}

// TestAccountManager_Client_WithoutExternalAccountBinding: an account with no
// binding registers, and its request carries none.
func TestAccountManager_Client_WithoutExternalAccountBinding(t *testing.T) {
	server := newEABDirectory(t)
	am := NewAccountManager(eabTestConfig(t, server.URL+"/directory", nil), testLogger())

	c, err := am.Client(context.Background(), eabTestAccount)
	require.NoError(t, err)
	_, err = c.RegisterAccount()
	require.NoError(t, err)
	assert.Nil(t, sentBinding(t, server.newAccount(t)))
}

// TestAccountManager_RefusesInvalidExternalAccountBinding: a binding the
// client could not send is refused when it is configured and again when the
// client is built, before any key is generated or any request is sent, and
// the key is in no error and no log line.
func TestAccountManager_RefusesInvalidExternalAccountBinding(t *testing.T) {
	key := eabTestKey()
	valid := base64.RawURLEncoding.EncodeToString(key)
	for name, tc := range map[string]struct {
		eab   EABConfig
		field string
	}{
		"no values":              {EABConfig{}, "eab.kid"},
		"key without key ID":     {EABConfig{HMACKey: valid}, "eab.kid"},
		"key ID without key":     {EABConfig{KID: eabTestKeyID}, "eab.hmac_key"},
		"key does not decode":    {EABConfig{KID: eabTestKeyID, HMACKey: valid[:20] + "!" + valid[20:]}, "eab.hmac_key"},
		"key in base64 alphabet": {EABConfig{KID: eabTestKeyID, HMACKey: base64.StdEncoding.EncodeToString(key)}, "eab.hmac_key"},
		"key with wrong padding": {EABConfig{KID: eabTestKeyID, HMACKey: valid + "=="}, "eab.hmac_key"},
		"key decodes to nothing": {EABConfig{KID: eabTestKeyID, HMACKey: "\n"}, "eab.hmac_key"},
	} {
		t.Run(name, func(t *testing.T) {
			server := newEABDirectory(t)
			cfg := eabTestConfig(t, server.URL+"/directory", &tc.eab)
			// Generating a key for this algorithm fails with its own error,
			// so the refusal below shows that no key was asked for.
			cfg.Accounts[eabTestAccount].Key.Algorithm = "none"
			var logs bytes.Buffer
			am := NewAccountManager(cfg, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

			c, clientErr := am.Client(context.Background(), eabTestAccount)
			assert.Nil(t, c)
			added := *cfg.Accounts[eabTestAccount]
			for step, err := range map[string]error{
				"Client":   clientErr,
				"Add":      am.Add(context.Background(), "added", &added),
				"Validate": cfg.Validate(),
			} {
				var refused ErrInvalidAccountConfig
				require.ErrorAs(t, err, &refused, step)
				assert.Contains(t, refused.Reason, tc.field, step)
				if step == "Add" {
					assert.Equal(t, "added", refused.Name)
				} else {
					assert.Equal(t, eabTestAccount, refused.Name, step)
				}
				if strings.TrimSpace(tc.eab.HMACKey) != "" {
					assertNoEABKey(t, err.Error(), tc.eab.HMACKey, key)
				}
			}
			_, err := am.Get("added")
			assert.Error(t, err, "the refused account was added")
			assert.Zero(t, server.requests(), "requests sent")
			if strings.TrimSpace(tc.eab.HMACKey) != "" {
				assertNoEABKey(t, logs.String(), tc.eab.HMACKey, key)
			}
		})
	}
}

// TestGenerateSigner_ECDSA_P384 verifies that ECDSA with P-384 curve produces
// the correct key type and curve.
func TestGenerateSigner_ECDSA_P384(t *testing.T) {
	keyCfg := &KeyConfig{
		Algorithm: "ECDSA",
		Store:     "software",
		ECC:       &ECCConfig{Curve: "P-384"},
	}
	signer, err := generateSigner(keyCfg)
	require.NoError(t, err)

	key, ok := signer.(*ecdsa.PrivateKey)
	require.True(t, ok, "expected *ecdsa.PrivateKey")
	assert.Equal(t, elliptic.P384(), key.Curve)
}

// TestGenerateSigner_ECDSA_P521 verifies that ECDSA with P-521 curve produces
// the correct key type and curve.
func TestGenerateSigner_ECDSA_P521(t *testing.T) {
	keyCfg := &KeyConfig{
		Algorithm: "ECDSA",
		Store:     "software",
		ECC:       &ECCConfig{Curve: "P-521"},
	}
	signer, err := generateSigner(keyCfg)
	require.NoError(t, err)

	key, ok := signer.(*ecdsa.PrivateKey)
	require.True(t, ok, "expected *ecdsa.PrivateKey")
	assert.Equal(t, elliptic.P521(), key.Curve)
}

// TestGenerateSigner_ECDSA_DefaultCurve verifies that ECDSA with nil ECC config
// defaults to P-256.
func TestGenerateSigner_ECDSA_DefaultCurve(t *testing.T) {
	keyCfg := &KeyConfig{
		Algorithm: "ECDSA",
		Store:     "software",
	}
	signer, err := generateSigner(keyCfg)
	require.NoError(t, err)

	key, ok := signer.(*ecdsa.PrivateKey)
	require.True(t, ok, "expected *ecdsa.PrivateKey")
	assert.Equal(t, elliptic.P256(), key.Curve)
}

// TestGenerateSigner_RSA_Default verifies that RSA without explicit key size
// defaults to 2048 bits.
func TestGenerateSigner_RSA_Default(t *testing.T) {
	keyCfg := &KeyConfig{
		Algorithm: "RSA",
		Store:     "software",
	}
	signer, err := generateSigner(keyCfg)
	require.NoError(t, err)

	key, ok := signer.(*rsa.PrivateKey)
	require.True(t, ok, "expected *rsa.PrivateKey")
	assert.Equal(t, 2048, key.N.BitLen())
}

// TestGenerateSigner_RSA_4096 verifies that RSA with explicit 4096-bit key size
// produces a key of the correct length.
func TestGenerateSigner_RSA_4096(t *testing.T) {
	keyCfg := &KeyConfig{
		Algorithm: "RSA",
		Store:     "software",
		RSA:       &RSAConfig{KeySize: 4096},
	}
	signer, err := generateSigner(keyCfg)
	require.NoError(t, err)

	key, ok := signer.(*rsa.PrivateKey)
	require.True(t, ok, "expected *rsa.PrivateKey")
	assert.Equal(t, 4096, key.N.BitLen())
}

// TestGenerateSigner_RSA_RefusesOversizedKey proves generateSigner refuses
// an RSA key size above the project's RSAKeySize4096 ceiling before
// rsa.GenerateKey ever runs. rsa.GenerateKey cannot be cancelled and its
// cost grows with the cube of the modulus size, so an unvalidated
// account/certificate KeyConfig let a single request pin a CPU core for
// minutes to hours (go-xkms#1260).
func TestGenerateSigner_RSA_RefusesOversizedKey(t *testing.T) {
	keyCfg := &KeyConfig{
		Algorithm: "RSA",
		Store:     "software",
		RSA:       &RSAConfig{KeySize: 65536},
	}
	_, err := generateSigner(keyCfg)
	require.Error(t, err)

	var keyGenErr ErrKeyGeneration
	require.True(t, errors.As(err, &keyGenErr), "expected ErrKeyGeneration, got %T: %v", err, err)

	var sizeErr *types.RSAKeySizeError
	require.True(t, errors.As(err, &sizeErr), "expected *types.RSAKeySizeError, got %T: %v", err, err)
	assert.Equal(t, 65536, sizeErr.Requested)
}

// TestGenerateSigner_Ed25519 verifies that Ed25519 produces a valid
// ed25519.PrivateKey signer.
func TestGenerateSigner_Ed25519(t *testing.T) {
	keyCfg := &KeyConfig{
		Algorithm: "ED25519",
		Store:     "software",
	}
	signer, err := generateSigner(keyCfg)
	require.NoError(t, err)

	_, ok := signer.(ed25519.PrivateKey)
	require.True(t, ok, "expected ed25519.PrivateKey")
}

// TestGenerateSigner_UnsupportedAlgorithm verifies that an unknown algorithm
// returns ErrKeyGeneration.
func TestGenerateSigner_UnsupportedAlgorithm(t *testing.T) {
	keyCfg := &KeyConfig{
		Algorithm: "UNKNOWN",
		Store:     "software",
	}
	_, err := generateSigner(keyCfg)
	var target ErrKeyGeneration
	require.True(t, errors.As(err, &target))
	assert.Equal(t, "UNKNOWN", target.Algorithm)
	assert.Contains(t, target.Error(), "unsupported algorithm")
}

// TestGenerateSigner_CaseInsensitive verifies that algorithm matching is
// case-insensitive (e.g., "ecdsa" works the same as "ECDSA").
func TestGenerateSigner_CaseInsensitive(t *testing.T) {
	keyCfg := &KeyConfig{
		Algorithm: "ecdsa",
		Store:     "software",
		ECC:       &ECCConfig{Curve: "P-256"},
	}
	signer, err := generateSigner(keyCfg)
	require.NoError(t, err)

	key, ok := signer.(*ecdsa.PrivateKey)
	require.True(t, ok, "expected *ecdsa.PrivateKey")
	assert.Equal(t, elliptic.P256(), key.Curve)
}

// TestGenerateSigner_ECDSA_InvalidCurve verifies that an unsupported ECDSA
// curve returns ErrKeyGeneration.
func TestGenerateSigner_ECDSA_InvalidCurve(t *testing.T) {
	keyCfg := &KeyConfig{
		Algorithm: "ECDSA",
		Store:     "software",
		ECC:       &ECCConfig{Curve: "P-999"},
	}
	_, err := generateSigner(keyCfg)
	var target ErrKeyGeneration
	require.True(t, errors.As(err, &target))
	assert.Equal(t, "ECDSA", target.Algorithm)
	assert.Contains(t, target.Error(), "unsupported curve")
}

// TestValidateAccountConfig_MissingFields uses a table-driven approach to
// verify that each required field produces a validation error when absent.
func TestValidateAccountConfig_MissingFields(t *testing.T) {
	tests := []struct {
		name     string
		mutate   func(cfg *AccountConfig)
		contains string
	}{
		{
			name: "missing directory URL",
			mutate: func(cfg *AccountConfig) {
				cfg.DirectoryURL = ""
			},
			contains: "directory URL",
		},
		{
			name: "missing email",
			mutate: func(cfg *AccountConfig) {
				cfg.Email = ""
			},
			contains: "email",
		},
		{
			name: "nil key config",
			mutate: func(cfg *AccountConfig) {
				cfg.Key = nil
			},
			contains: "key configuration",
		},
		{
			name: "missing algorithm",
			mutate: func(cfg *AccountConfig) {
				cfg.Key.Algorithm = ""
			},
			contains: "key algorithm",
		},
		{
			name: "missing store",
			mutate: func(cfg *AccountConfig) {
				cfg.Key.Store = ""
			},
			contains: "key store",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validAccountConfig()
			tt.mutate(cfg)

			err := validateAccountConfig("test-account", cfg)
			require.Error(t, err)

			var target ErrInvalidAccountConfig
			require.True(t, errors.As(err, &target))
			assert.Equal(t, "test-account", target.Name)
			assert.Contains(t, target.Reason, tt.contains)
		})
	}
}

// TestCreateStateBackend_FilesystemToLocal verifies that the "filesystem"
// backend string is remapped to the always-available "local" object-storage
// provider before being opened through the storage engine. The error (if any)
// must come from the storage layer, never an "unsupported provider".
func TestCreateStateBackend_FilesystemToLocal(t *testing.T) {
	storageCfg := StorageConfig{
		Backend: "filesystem",
		Options: map[string]interface{}{
			"path": t.TempDir(),
		},
	}
	backend, err := createStateBackend(storageCfg)
	if err != nil {
		assert.NotContains(t, err.Error(), "unsupported provider")
		return
	}
	_ = backend.Close()
}

// TestCreateStateBackend_ForwardsCredentialFiles verifies the storage
// credential files reach the object-store engine: the local provider reads no
// credential, so go-qrdb refuses the files it was handed instead of silently
// dropping them (issue #2597).
func TestCreateStateBackend_ForwardsCredentialFiles(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret-key")
	require.NoError(t, os.WriteFile(secretFile, []byte("example-secret"), 0o600))
	storageCfg := StorageConfig{
		Backend: "local",
		Options: map[string]interface{}{"path": t.TempDir()},
		CredentialFiles: StorageCredentialFiles{
			SecretFile: secretFile,
		},
	}
	backend, err := createStateBackend(storageCfg)
	if backend != nil {
		_ = backend.Close()
	}
	var ignored *qrdbstorage.ObjStoreCredentialIgnoredError
	require.ErrorAs(t, err, &ignored)
}

// TestStateEngineConfig_ForwardsEachCredentialFile verifies the access-key
// and secret-key paths of a loaded storage configuration each reach their own
// engine field, so a bucket that needs the pair receives both (issue #2597).
func TestStateEngineConfig_ForwardsEachCredentialFile(t *testing.T) {
	const doc = `
backend: s3
options:
  bucket: acme-state
credential_files:
  key_file: /run/secrets/acme-access-key
  secret_file: /run/secrets/acme-secret-key
`
	var storageCfg StorageConfig
	require.NoError(t, yaml.Unmarshal([]byte(doc), &storageCfg))

	engineCfg := stateEngineConfig(storageCfg)
	assert.Equal(t, "s3", engineCfg.Provider)
	assert.Equal(t, "acme-state", engineCfg.Options["bucket"])
	assert.Equal(t, "/run/secrets/acme-access-key", engineCfg.CredentialFiles.KeyFile)
	assert.Equal(t, "/run/secrets/acme-secret-key", engineCfg.CredentialFiles.SecretFile)
}
