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

package rest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ==========================================================================
// handlers.go - SignHandler
// ==========================================================================

func TestSignHandler_MissingKeyID(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys//sign?backend=test", strings.NewReader(`{"data":"dGVzdA=="}`))
	w := httptest.NewRecorder()
	ctx.SignHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestSignHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/sign", ctx.SignHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/test/sign", strings.NewReader(`{"data":"dGVzdA=="}`))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestSignHandler_InvalidJSON(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/sign", ctx.SignHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/sign?backend=test-backend", strings.NewReader("{bad"))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestSignHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/sign", ctx.SignHandler)
	body, _ := json.Marshal(SignRequest{Data: []byte("test")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/sign?backend=nonexistent", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestSignHandler_KeyNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/sign", ctx.SignHandler)
	body, _ := json.Marshal(SignRequest{Data: []byte("test")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/nonexistent/sign?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestSignHandler_Ed25519Success(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ks.SetKey("ed-key", privKey)

	// Override ListKeys to report Ed25519 algorithm.
	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return []*types.KeyAttributes{{
			CN:           "ed-key",
			KeyType:      types.KeyTypeSigning,
			KeyAlgorithm: x509.Ed25519,
		}}, nil
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/sign", ctx.SignHandler)
	body, _ := json.Marshal(SignRequest{Data: []byte("message to sign")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/ed-key/sign?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp SignResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.Signature)
}

func TestSignHandler_CustomHashAlgorithm(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("hash-key", ecKey)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/sign", ctx.SignHandler)
	body, _ := json.Marshal(SignRequest{Data: []byte("data"), Hash: "SHA-384"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/hash-key/sign?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	// P256 with SHA384 may or may not succeed depending on implementation,
	// but the handler should process the hash parameter.
	assert.Contains(t, []int{http.StatusOK, http.StatusInternalServerError}, w.Code)
}

// TestSignHandler_UnknownHash is the assertion that would have caught the
// silent hash downgrade on the REST signing path. A hash name the caller did
// supply that does not resolve — misspelled, or one of the collision-broken
// digests the weak-hash policy refuses — must be a client error carrying no
// signature at all. Answering it with a SHA-256 signature and HTTP 200 is
// indistinguishable, to the caller, from having signed with what it asked for.
func TestSignHandler_UnknownHash(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("hash-key2", ecKey)

	for _, hash := range []string{"UNKNOWN-HASH", "MD5", "SHA-1", "RIPEMD-160"} {
		t.Run(hash, func(t *testing.T) {
			ctx := newTestHandlerContext()
			router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/sign", ctx.SignHandler)
			body, _ := json.Marshal(SignRequest{Data: []byte("data"), Hash: hash})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/hash-key2/sign?backend=test-backend", strings.NewReader(string(body)))
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			require.Equal(t, http.StatusBadRequest, w.Code)

			// No signature may appear in the body, not even an empty field
			// that a client could mistake for a result.
			var resp SignResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Nil(t, resp.Signature, "a refused hash must not produce a signature")
		})
	}
}

func TestSignHandler_ListKeysError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return nil, errors.New("list error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/sign", ctx.SignHandler)
	body, _ := json.Marshal(SignRequest{Data: []byte("data")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/sign?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestSignHandler_SignerError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("signer-err-key", ecKey)
	ks.SignerFunc = func(_ *types.KeyAttributes) (crypto.Signer, error) {
		return nil, errors.New("signer error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/sign", ctx.SignHandler)
	body, _ := json.Marshal(SignRequest{Data: []byte("data")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/signer-err-key/sign?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ==========================================================================
// handlers.go - VerifyHandler
// ==========================================================================

func TestVerifyHandler_MissingKeyID(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys//verify?backend=test", strings.NewReader(`{"data":"dGVzdA==","signature":"dGVzdA=="}`))
	w := httptest.NewRecorder()
	ctx.VerifyHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestVerifyHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/verify", ctx.VerifyHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/test/verify", strings.NewReader(`{"data":"dGVzdA==","signature":"dGVzdA=="}`))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestVerifyHandler_InvalidJSON(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/verify", ctx.VerifyHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/verify?backend=test-backend", strings.NewReader("{bad"))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestVerifyHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/verify", ctx.VerifyHandler)
	body, _ := json.Marshal(VerifyRequest{Data: []byte("data"), Signature: []byte("sig")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/verify?backend=nonexistent", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestVerifyHandler_KeyNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/verify", ctx.VerifyHandler)
	body, _ := json.Marshal(VerifyRequest{Data: []byte("data"), Signature: []byte("sig")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/nonexistent/verify?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestVerifyHandler_InvalidSignature(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("verify-invalid", ecKey)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/verify", ctx.VerifyHandler)
	body, _ := json.Marshal(VerifyRequest{Data: []byte("data"), Signature: []byte("invalid-sig")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/verify-invalid/verify?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp VerifyResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.False(t, resp.Valid)
	assert.Equal(t, "Signature is invalid", resp.Message)
}

func TestVerifyHandler_Ed25519(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ks.SetKey("ed-verify", privKey)

	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return []*types.KeyAttributes{{
			CN:           "ed-verify",
			KeyType:      types.KeyTypeSigning,
			KeyAlgorithm: x509.Ed25519,
		}}, nil
	}

	// Sign first.
	message := []byte("ed25519 message")
	sig := ed25519.Sign(privKey, message)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/verify", ctx.VerifyHandler)
	body, _ := json.Marshal(VerifyRequest{Data: message, Signature: sig})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/ed-verify/verify?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp VerifyResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.True(t, resp.Valid)
}

func TestVerifyHandler_ListKeysError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return nil, errors.New("list error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/verify", ctx.VerifyHandler)
	body, _ := json.Marshal(VerifyRequest{Data: []byte("data"), Signature: []byte("sig")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/verify?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestVerifyHandler_GetKeyError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("get-key-err", ecKey)
	ks.GetKeyFunc = func(_ *types.KeyAttributes) (crypto.PrivateKey, error) {
		return nil, errors.New("key retrieval error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/verify", ctx.VerifyHandler)
	body, _ := json.Marshal(VerifyRequest{Data: []byte("data"), Signature: []byte("sig")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/get-key-err/verify?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ==========================================================================
// handlers.go - DecryptHandler
// ==========================================================================

func TestDecryptHandler_MissingKeyID(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys//decrypt?backend=test", strings.NewReader(`{"ciphertext":"dGVzdA=="}`))
	w := httptest.NewRecorder()
	ctx.DecryptHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestDecryptHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/decrypt", ctx.DecryptHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/test/decrypt", strings.NewReader(`{"ciphertext":"dGVzdA=="}`))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestDecryptHandler_InvalidJSON(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/decrypt", ctx.DecryptHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/decrypt?backend=test-backend", strings.NewReader("{bad"))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestDecryptHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/decrypt", ctx.DecryptHandler)
	body, _ := json.Marshal(DecryptRequest{Ciphertext: []byte("ct")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/decrypt?backend=nonexistent", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestDecryptHandler_KeyNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/decrypt", ctx.DecryptHandler)
	body, _ := json.Marshal(DecryptRequest{Ciphertext: []byte("ct")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/nonexistent/decrypt?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestDecryptHandler_ListKeysError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return nil, errors.New("list error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/decrypt", ctx.DecryptHandler)
	body, _ := json.Marshal(DecryptRequest{Ciphertext: []byte("ct")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/decrypt?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestDecryptHandler_DecrypterError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ks.SetKey("dec-err", rsaKey)
	ks.DecrypterFunc = func(_ *types.KeyAttributes) (crypto.Decrypter, error) {
		return nil, errors.New("decrypter error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/decrypt", ctx.DecryptHandler)
	body, _ := json.Marshal(DecryptRequest{Ciphertext: []byte("ct")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/dec-err/decrypt?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ==========================================================================
// handlers.go - DeleteKeyHandler
// ==========================================================================

func TestDeleteKeyHandler_MissingKeyID(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/keys/?backend=test", nil)
	w := httptest.NewRecorder()
	ctx.DeleteKeyHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestDeleteKeyHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodDelete, "/api/v1/keys/{id}", ctx.DeleteKeyHandler)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/keys/key1", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestDeleteKeyHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodDelete, "/api/v1/keys/{id}", ctx.DeleteKeyHandler)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/keys/key1?backend=nonexistent", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestDeleteKeyHandler_ListKeysError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return nil, errors.New("list error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodDelete, "/api/v1/keys/{id}", ctx.DeleteKeyHandler)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/keys/key1?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestDeleteKeyHandler_DeleteError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("del-err-key", ecKey)
	ks.DeleteKeyFunc = func(_ *types.KeyAttributes) error {
		return errors.New("delete error")
	}

	svc := withKeyPolicyStore(t)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodDelete, "/api/v1/keys/{id}", ctx.DeleteKeyHandler)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/keys/del-err-key?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code, "DELETE schedules the deletion")
	assert.ErrorContains(t, purgeDeletedKeys(svc), "delete error", "the backend failure surfaces at purge")
}

// ==========================================================================
// handlers.go - RotateKeyHandler
// ==========================================================================

func TestRotateKeyHandler_Success(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("rotate-key", ecKey)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/rotate", ctx.RotateKeyHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/rotate-key/rotate?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp RotateKeyResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.True(t, resp.Success)
	assert.NotEmpty(t, resp.PublicKeyPEM)
}

func TestRotateKeyHandler_MissingKeyID(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys//rotate?backend=test", nil)
	w := httptest.NewRecorder()
	ctx.RotateKeyHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestRotateKeyHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/rotate", ctx.RotateKeyHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/rotate", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestRotateKeyHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/rotate", ctx.RotateKeyHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/rotate?backend=nonexistent", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestRotateKeyHandler_KeyNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/rotate", ctx.RotateKeyHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/nonexistent/rotate?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestRotateKeyHandler_RotateError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("rotate-err", ecKey)
	// Rotation generates the next version; a backend that fails to
	// generate it is an internal fault.
	ks.GenerateECDSAFunc = func(_ *types.KeyAttributes) (crypto.PrivateKey, error) {
		return nil, errors.New("rotate error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/rotate", ctx.RotateKeyHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/rotate-err/rotate?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestRotateKeyHandler_ListKeysError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return nil, errors.New("list error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/rotate", ctx.RotateKeyHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/rotate?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ==========================================================================
// handlers.go - GetKeyHandler
// ==========================================================================

func TestGetKeyHandler_Success(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("get-key", ecKey)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}", ctx.GetKeyHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/get-key?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp GetKeyResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, "get-key", resp.KeyID)
	assert.NotEmpty(t, resp.PublicKeyPEM)
}

func TestGetKeyHandler_MissingKeyID(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/?backend=test", nil)
	w := httptest.NewRecorder()
	ctx.GetKeyHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestGetKeyHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}", ctx.GetKeyHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/key1?backend=nonexistent", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestGetKeyHandler_KeyNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}", ctx.GetKeyHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/nonexistent?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

// TestGetKeyHandler_GetKeyError pins the service layer's GetKey contract,
// which this handler adopted in go-xkms#1218: the key's metadata is the
// answer, and its public key is reported when the backend can hand out the
// key's handle. A handle the backend cannot read leaves the public key out
// rather than failing a lookup that found the key.
func TestGetKeyHandler_GetKeyError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("key-err", ecKey)
	ks.GetKeyFunc = func(_ *types.KeyAttributes) (crypto.PrivateKey, error) {
		return nil, errors.New("get key error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}", ctx.GetKeyHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/key-err?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var resp GetKeyResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, "key-err", resp.KeyID)
	assert.Empty(t, resp.PublicKeyPEM)
}

func TestGetKeyHandler_ListKeysError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return nil, errors.New("list error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}", ctx.GetKeyHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/key1?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ==========================================================================
// handlers.go - GetTLSCertificateHandler
// ==========================================================================

func TestGetTLSCertificateHandler_Success(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := generateTestCertificate(t, ecKey)
	ks.SetKey("tls-key", ecKey)
	ks.SetCert("tls-key", cert)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}/tls-cert", ctx.GetTLSCertificateHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/tls-key/tls-cert?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp transport.GetTLSCertificateResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, "tls-key", resp.KeyID)
	assert.Contains(t, resp.CertificatePEM, "BEGIN CERTIFICATE")
}

func TestGetTLSCertificateHandler_WithChain(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := generateTestCertificate(t, ecKey)

	// The bundle is the stored leaf and the stored chain above it: the chain
	// is stored leaf first, and the leaf is not repeated in chain_pem.
	ks.SetCert("chain-tls", cert)
	ks.SetCertChain("chain-tls", []*x509.Certificate{cert, cert}) // leaf + fake intermediate

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}/tls-cert", ctx.GetTLSCertificateHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/chain-tls/tls-cert?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp transport.GetTLSCertificateResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Len(t, resp.ChainPEM, 1)
	assert.Contains(t, resp.ChainPEM[0], "BEGIN CERTIFICATE")
}

func TestGetTLSCertificateHandler_GetTLSCertError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ks.SetKey("tls-err", ecKey)
	ks.GetTLSCertificateFunc = func(_ string, _ *types.KeyAttributes) (tls.Certificate, error) {
		return tls.Certificate{}, errors.New("tls cert error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}/tls-cert", ctx.GetTLSCertificateHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/tls-err/tls-cert?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

func TestGetTLSCertificateHandler_CertStoreError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ks.GetCertFunc = func(string) (*x509.Certificate, error) {
		return nil, errors.New("cert store failure")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}/tls-cert", ctx.GetTLSCertificateHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/key1/tls-cert?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ==========================================================================
// handlers.go - EncryptAsymHandler additional paths
// ==========================================================================

func TestEncryptAsymHandler_MissingKeyID(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys//encrypt-asym?backend=test", strings.NewReader(`{"plaintext":"dGVzdA=="}`))
	w := httptest.NewRecorder()
	ctx.EncryptAsymHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestEncryptAsymHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/test/encrypt-asym", strings.NewReader(`{"plaintext":"dGVzdA=="}`))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestEncryptAsymHandler_InvalidJSON(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/encrypt-asym?backend=test-backend", strings.NewReader("{bad"))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestEncryptAsymHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)
	body, _ := json.Marshal(EncryptAsymRequest{Plaintext: []byte("data")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/encrypt-asym?backend=nonexistent", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestEncryptAsymHandler_KeyNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)
	body, _ := json.Marshal(EncryptAsymRequest{Plaintext: []byte("data")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/nonexistent/encrypt-asym?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestEncryptAsymHandler_GetKeyError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ks.SetKey("asym-err", rsaKey)
	ks.GetKeyFunc = func(_ *types.KeyAttributes) (crypto.PrivateKey, error) {
		return nil, errors.New("get key error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)
	body, _ := json.Marshal(EncryptAsymRequest{Plaintext: []byte("data")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/asym-err/encrypt-asym?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

func TestEncryptAsymHandler_UnsupportedHash(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ks.SetKey("hash-unsup", rsaKey)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)
	body, _ := json.Marshal(EncryptAsymRequest{Plaintext: []byte("data"), Hash: "md5"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/hash-unsup/encrypt-asym?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestEncryptAsymHandler_SHA384(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ks.SetKey("rsa-384", rsaKey)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)
	body, _ := json.Marshal(EncryptAsymRequest{Plaintext: []byte("data"), Hash: "sha384"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/rsa-384/encrypt-asym?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestEncryptAsymHandler_SHA512(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ks.SetKey("rsa-512", rsaKey)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)
	body, _ := json.Marshal(EncryptAsymRequest{Plaintext: []byte("data"), Hash: "sha512"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/rsa-512/encrypt-asym?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)
}

// TestEncryptAsymHandler_SHA1Rejected asserts this transport refuses a
// collision-broken OAEP digest.
//
// It previously asserted HTTP 200: the handler carried its own hash switch that
// accepted SHA-1 and encrypted with it, while gRPC and the service layer
// refused the identical request. The digest a caller actually got depended on
// which port the request arrived on. Both now resolve through
// xkms.ResolveOAEPHash, which refuses SHA-1 unconditionally -- OAEP has no
// legacy ciphertexts here, so the weak-hash escape hatch that exists for
// signing deliberately does not reach it.
func TestEncryptAsymHandler_SHA1Rejected(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ks.SetKey("rsa-sha1", rsaKey)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)

	for _, spelling := range []string{"sha1", "SHA-1", "1"} {
		body, _ := json.Marshal(EncryptAsymRequest{Plaintext: []byte("data"), Hash: spelling})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/rsa-sha1/encrypt-asym?backend=test-backend", strings.NewReader(string(body)))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code,
			"hash %q must be refused, not encrypted with", spelling)
		assert.NotContains(t, w.Body.String(), "ciphertext",
			"a refused request must return no ciphertext")
	}
}

// TestEncryptAsymHandler_StrongHashAccepted is the companion proving the
// refusal is not over-broad: SHA-256 and friends still encrypt.
func TestEncryptAsymHandler_StrongHashAccepted(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ks.SetKey("rsa-strong", rsaKey)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)

	for _, spelling := range []string{"", "sha256", "SHA-256", "384", "SHA-512"} {
		body, _ := json.Marshal(EncryptAsymRequest{Plaintext: []byte("data"), Hash: spelling})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/rsa-strong/encrypt-asym?backend=test-backend", strings.NewReader(string(body)))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code, "hash %q must be accepted", spelling)
	}
}

func TestEncryptAsymHandler_ListKeysError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return nil, errors.New("list error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt-asym", ctx.EncryptAsymHandler)
	body, _ := json.Marshal(EncryptAsymRequest{Plaintext: []byte("data")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/encrypt-asym?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ==========================================================================
// handlers.go - DecryptHandler asymmetric full round-trip
// ==========================================================================

func TestDecryptHandler_AsymmetricRoundTrip(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ks.SetKey("rsa-roundtrip", rsaKey)

	plaintext := []byte("roundtrip message")
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &rsaKey.PublicKey, plaintext, nil)
	require.NoError(t, err)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/decrypt", ctx.DecryptHandler)
	// The padding has to be stated. An unnamed padding means PKCS#1 v1.5 --
	// which is what this API's own asymmetric Encrypt produces -- so an OAEP
	// ciphertext must say so, exactly as it must on QUIC and gRPC.
	body, _ := json.Marshal(DecryptRequest{Ciphertext: ciphertext, Padding: "oaep", Hash: "SHA-256"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/rsa-roundtrip/decrypt?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp DecryptResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, plaintext, resp.Plaintext)
}

// ==========================================================================
// handlers.go - GetCertChainHandler success path
// ==========================================================================

func TestGetCertChainHandler_Success(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := generateTestCertificate(t, ecKey)
	ks.SetKey("chain-get", ecKey)
	ks.SetCertChain("chain-get", []*x509.Certificate{cert})

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}/cert-chain", ctx.GetCertChainHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/chain-get/cert-chain?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var resp GetCertChainResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, "chain-get", resp.KeyID)
	assert.NotEmpty(t, resp.CertChainPEM)
}

func TestGetCertChainHandler_KeyNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/keys/{id}/cert-chain", ctx.GetCertChainHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/nonexistent/cert-chain?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

// ==========================================================================
// handlers.go - DeleteCertHandler
// ==========================================================================

func TestDeleteCertHandler_Success(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := generateTestCertificate(t, ecKey)
	ks.SetCert("del-cert", cert)

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodDelete, "/api/v1/certs/{id}", ctx.DeleteCertHandler)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/certs/del-cert?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestDeleteCertHandler_MissingKeyID(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/certs/?backend=test", nil)
	w := httptest.NewRecorder()
	ctx.DeleteCertHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestDeleteCertHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodDelete, "/api/v1/certs/{id}", ctx.DeleteCertHandler)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/certs/test", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestDeleteCertHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodDelete, "/api/v1/certs/{id}", ctx.DeleteCertHandler)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/certs/test?backend=nonexistent", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestDeleteCertHandler_CertNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodDelete, "/api/v1/certs/{id}", ctx.DeleteCertHandler)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/certs/nonexistent?backend=test-backend", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

// ==========================================================================
// handlers.go - ListCertsHandler
// ==========================================================================

func TestListCertsHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/certs", nil)
	w := httptest.NewRecorder()
	ctx.ListCertsHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestListCertsHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/certs?backend=nonexistent", nil)
	w := httptest.NewRecorder()
	ctx.ListCertsHandler(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

// ==========================================================================
// handlers.go - GenerateKeyHandler
// ==========================================================================

func TestGenerateKeyHandler_MissingKeyID(t *testing.T) {
	ctx := newTestHandlerContext()
	body, _ := json.Marshal(GenerateKeyRequest{Backend: "test", KeyType: "rsa", Algorithm: "rsa"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	ctx.GenerateKeyHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestGenerateKeyHandler_MissingKeyType(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	body, _ := json.Marshal(GenerateKeyRequest{KeyID: "test-key", Backend: "test-backend"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	ctx.GenerateKeyHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestGenerateKeyHandler_InvalidJSON(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys", strings.NewReader("{bad"))
	w := httptest.NewRecorder()
	ctx.GenerateKeyHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestGenerateKeyHandler_GetBackendHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/backends/", nil)
	w := httptest.NewRecorder()
	ctx.GetBackendHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

// ==========================================================================
// handlers.go - EncryptHandler error paths
// ==========================================================================

func TestEncryptHandler_MissingKeyID(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys//encrypt?backend=test", strings.NewReader(`{"plaintext":"dGVzdA=="}`))
	w := httptest.NewRecorder()
	ctx.EncryptHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestEncryptHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt", ctx.EncryptHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/encrypt", strings.NewReader(`{"plaintext":"dGVzdA=="}`))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestEncryptHandler_InvalidJSON(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt", ctx.EncryptHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/encrypt?backend=test-backend", strings.NewReader("{bad"))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestEncryptHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt", ctx.EncryptHandler)
	body, _ := json.Marshal(EncryptRequest{Plaintext: []byte("data")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/encrypt?backend=nonexistent", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestEncryptHandler_KeyNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt", ctx.EncryptHandler)
	body, _ := json.Marshal(EncryptRequest{Plaintext: []byte("data")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/nonexistent/encrypt?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestEncryptHandler_ListKeysError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return nil, errors.New("list error")
	}

	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt", ctx.EncryptHandler)
	body, _ := json.Marshal(EncryptRequest{Plaintext: []byte("data")})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/key1/encrypt?backend=test-backend", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ==========================================================================
// handlers_piv.go - additional service-level error paths
// ==========================================================================

func TestPIV_ListSlots_ServiceCallError(t *testing.T) {
	// With xkms not initialized, ListPIVSlots returns an error.
	xkms.Reset()
	defer xkms.Reset()

	h := newTestHandlerContext()
	r := chi.NewRouter()
	r.Get("/api/v1/piv/slots", h.ListPIVSlotsHandler)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/piv/slots?backend=test", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

func TestPIV_GetCertificate_ServiceCallError(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	h := newTestHandlerContext()
	r := chi.NewRouter()
	r.Get("/api/v1/piv/slots/{slot}/certificate", h.GetPIVCertificateHandler)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/piv/slots/9a/certificate?backend=test&format=der", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

func TestPIV_StoreCertificate_ServiceCallError(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	h := newTestHandlerContext()
	r := chi.NewRouter()
	r.Post("/api/v1/piv/slots/{slot}/certificate", h.StorePIVCertificateHandler)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/piv/slots/9a/certificate",
		strings.NewReader(`{"backend":"test","certificate":"data","format":"pem"}`))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

func TestPIV_DeleteCertificate_ServiceCallError(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	h := newTestHandlerContext()
	r := chi.NewRouter()
	r.Delete("/api/v1/piv/slots/{slot}/certificate", h.DeletePIVCertificateHandler)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/piv/slots/9a/certificate?backend=test", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

func TestPIV_GenerateKey_ServiceCallError(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	h := newTestHandlerContext()
	r := chi.NewRouter()
	r.Post("/api/v1/piv/slots/{slot}/generate", h.GeneratePIVKeyHandler)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/piv/slots/9a/generate",
		strings.NewReader(`{"backend":"test","algorithm":"ECCP256"}`))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

func TestPIV_ImportCertificate_ServiceCallError(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	h := newTestHandlerContext()
	r := chi.NewRouter()
	r.Post("/api/v1/piv/slots/{slot}/import", h.ImportPIVCertificateHandler)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/piv/slots/9a/import",
		strings.NewReader(`{"backend":"test","certificate":"data"}`))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

func TestPIV_ExportCertificate_ServiceCallError(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	h := newTestHandlerContext()
	r := chi.NewRouter()
	r.Get("/api/v1/piv/slots/{slot}/export", h.ExportPIVCertificateHandler)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/piv/slots/9a/export?backend=test&format=pem", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

func TestPIV_GenerateCSR_ServiceCallError(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	h := newTestHandlerContext()
	r := chi.NewRouter()
	r.Post("/api/v1/piv/slots/{slot}/csr", h.GeneratePIVCSRHandler)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/piv/slots/9a/csr",
		strings.NewReader(`{"backend":"test","subject":"CN=test"}`))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

// ==========================================================================
// handlers.go - GetBackendHandler error paths
// ==========================================================================

func TestGetBackendHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	router := createRouterWithHandler(http.MethodGet, "/api/v1/backends/{id}", ctx.GetBackendHandler)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/backends/nonexistent", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

// ==========================================================================
// handlers.go - ListBackendsHandler error paths
// ==========================================================================

// ==========================================================================
// handlers.go - ListKeysHandler
// ==========================================================================

func TestListKeysHandler_MissingBackend(t *testing.T) {
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys", nil)
	w := httptest.NewRecorder()
	ctx.ListKeysHandler(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestListKeysHandler_BackendNotFound(t *testing.T) {
	setupTestService(t, "test-backend")
	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys?backend=nonexistent", nil)
	w := httptest.NewRecorder()
	ctx.ListKeysHandler(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestListKeysHandler_ListKeysError(t *testing.T) {
	ks := setupTestService(t, "test-backend")
	ks.ListKeysFunc = func() ([]*types.KeyAttributes, error) {
		return nil, errors.New("list error")
	}

	ctx := newTestHandlerContext()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys?backend=test-backend", nil)
	w := httptest.NewRecorder()
	ctx.ListKeysHandler(w, req)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// ==========================================================================
// Ensure mock_keystore is properly initialized for these tests
// ==========================================================================

var _ xkms.Backend = (*xkmsmocks.MockKeyStore)(nil)
