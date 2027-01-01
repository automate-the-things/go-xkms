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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const otaTestBoard = "stm32-h7"

// otaImageRouter routes the three OTA image-key handlers as routes.go does.
func otaImageRouter(h *HandlerContext) http.Handler {
	r := chi.NewRouter()
	r.Post("/api/v1/ota-image-keys/{board}", h.CreateOTAImageKeyHandler)
	r.Post("/api/v1/ota-image-keys/{board}/rotate", h.RotateOTAImageKeyHandler)
	r.Post("/api/v1/ota-image-keys/{board}/sign", h.SignOTAImageHandler)
	r.Get("/api/v1/ota-image-keys/{board}/public-key", h.ExportOTAImagePublicKeyHandler)
	return r
}

// serveOTA sends body to path as tenant A and returns the recorded response.
func serveOTA(t *testing.T, router http.Handler, path string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	router.ServeHTTP(w, tenantIdentityRequest(t, http.MethodPost, path, body, crossTenantA))
	return w
}

// otaPublicKey parses an ECDSA public key from a response's PEM.
func otaPublicKey(t *testing.T, pemText string) *ecdsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(pemText))
	require.NotNil(t, block, "response carries no public key PEM")
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	ec, ok := pub.(*ecdsa.PublicKey)
	require.True(t, ok, "public key is %T, not ECDSA", pub)
	return ec
}

// verifyOTASignature checks an ES256 OTA_AUTH signature in the RFC 9053
// §2.1 encoding: 32-byte big-endian r, then 32-byte big-endian s.
func verifyOTASignature(t *testing.T, pub *ecdsa.PublicKey, digest, sig []byte) bool {
	t.Helper()
	require.Len(t, sig, 64, "an ES256 OTA signature is r || s, 64 bytes")
	return ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

func TestOTAImageKeyHandlers_CreateRotateSign(t *testing.T) {
	h, _ := crossTenantHandlerContext(t)
	router := otaImageRouter(h)
	base := "/api/v1/ota-image-keys/" + otaTestBoard

	w := serveOTA(t, router, base, OTAImageKeyRequest{Backend: crossTenantSource, Algorithm: "ES256"})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created GenerateKeyResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	assert.Equal(t, "ota-image-"+otaTestBoard, created.KeyID)
	assert.Equal(t, elliptic.P256(), otaPublicKey(t, created.PublicKeyPEM).Curve)

	w = serveOTA(t, router, base+"/rotate", OTAImageKeyRequest{Backend: crossTenantSource})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var rotated RotateKeyResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rotated))
	assert.Equal(t, uint32(2), rotated.KeyVersion)

	digest := sha256.Sum256([]byte("firmware image"))
	w = serveOTA(t, router, base+"/sign", OTAImageSignRequest{
		Backend: crossTenantSource, Data: digest[:], DataIsDigest: true,
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var signed transport.OTAImageSignResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &signed))
	assert.Equal(t, uint32(2), signed.KeyVersion, "signs with the current version")
	assert.True(t, verifyOTASignature(t, otaPublicKey(t, rotated.PublicKeyPEM), digest[:], signed.Signature),
		"signature does not verify under the rotated key")
}

func TestOTAImageKeyHandlers_InvalidArgument(t *testing.T) {
	h, svc := crossTenantHandlerContext(t)
	router := otaImageRouter(h)

	// A key created outside the OTA path under a board's key ID, on P-384.
	scoped, err := svc.LookupTenantBackend(crossTenantSource, crossTenantA)
	require.NoError(t, err)
	_, err = scoped.GenerateECDSA(context.Background(), &types.KeyAttributes{
		CN:            "ota-image-p384-board",
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreSoftware,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()},
	})
	require.NoError(t, err)

	keyReq := OTAImageKeyRequest{Backend: crossTenantSource}
	signReq := OTAImageSignRequest{Backend: crossTenantSource, Data: []byte("image")}
	tests := []struct {
		name string
		path string
		body interface{}
	}{
		{"create malformed board id", "/api/v1/ota-image-keys/Bad--Board", keyReq},
		{"create non-ES256 algorithm", "/api/v1/ota-image-keys/" + otaTestBoard, OTAImageKeyRequest{Backend: crossTenantSource, Algorithm: "RS256"}},
		{"create missing backend", "/api/v1/ota-image-keys/" + otaTestBoard, OTAImageKeyRequest{}},
		{"rotate malformed board id", "/api/v1/ota-image-keys/bad--board/rotate", keyReq},
		{"rotate non-ES256 algorithm", "/api/v1/ota-image-keys/" + otaTestBoard + "/rotate", OTAImageKeyRequest{Backend: crossTenantSource, Algorithm: "PS256"}},
		{"rotate non-ES256 key", "/api/v1/ota-image-keys/p384-board/rotate", keyReq},
		{"sign malformed board id", "/api/v1/ota-image-keys/-board/sign", signReq},
		{"sign non-ES256 key", "/api/v1/ota-image-keys/p384-board/sign", signReq},
		{"sign missing backend", "/api/v1/ota-image-keys/" + otaTestBoard + "/sign", OTAImageSignRequest{Data: []byte("image")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := serveOTA(t, router, tc.path, tc.body)
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		})
	}
}

func TestOTAImageKeyHandlers_MalformedBody(t *testing.T) {
	h, _ := crossTenantHandlerContext(t)
	router := otaImageRouter(h)

	for _, suffix := range []string{"", "/rotate", "/sign"} {
		t.Run("path"+suffix, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ota-image-keys/"+otaTestBoard+suffix,
				bytes.NewBufferString("{not json"))
			router.ServeHTTP(w, req)
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		})
	}
}

func TestOTAImageKeyHandlers_UnknownBoardKey(t *testing.T) {
	h, _ := crossTenantHandlerContext(t)
	router := otaImageRouter(h)

	w := serveOTA(t, router, "/api/v1/ota-image-keys/"+otaTestBoard+"/rotate",
		OTAImageKeyRequest{Backend: crossTenantSource})
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

func TestOTAImageKeyHandlers_ExportPublicKey(t *testing.T) {
	h, _ := crossTenantHandlerContext(t)
	router := otaImageRouter(h)

	w := serveOTA(t, router, "/api/v1/ota-image-keys/"+otaTestBoard,
		OTAImageKeyRequest{Backend: crossTenantSource, Algorithm: "ES256"})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created GenerateKeyResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))

	get := func(board string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, tenantIdentityRequest(t, http.MethodGet,
			"/api/v1/ota-image-keys/"+board+"/public-key?backend="+crossTenantSource, nil, crossTenantA))
		return rec
	}

	w = get(otaTestBoard)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp struct {
		KeyID   string `json:"key_id"`
		BoardID string `json:"board_id"`
		Version uint32 `json:"version"`
		Raw     []byte `json:"raw"`
		COSEKey []byte `json:"cose_key"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, created.KeyID, resp.KeyID)
	assert.Equal(t, otaTestBoard, resp.BoardID)
	assert.Equal(t, uint32(1), resp.Version)
	pub := otaPublicKey(t, created.PublicKeyPEM)
	uncompressed, err := pub.Bytes()
	require.NoError(t, err)
	assert.Equal(t, uncompressed[1:], resp.Raw,
		"raw is the 64-byte X||Y of the board key")
	assert.NotEmpty(t, resp.COSEKey)

	w = get("pi5")
	assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

func TestOTAImageKeyRoutes_ExportPublicKeyNeedsKeysGet(t *testing.T) {
	for _, spec := range Routes() {
		if spec.Method == http.MethodGet && spec.Pattern == "/api/v1/ota-image-keys/{board}/public-key" {
			assert.Equal(t, RouteAuthPermission, spec.Auth)
			assert.Equal(t, "keys:get", spec.Resource+":"+spec.Action,
				"a caller without keys:get is refused with 403")
			return
		}
	}
	t.Fatal("GET /api/v1/ota-image-keys/{board}/public-key is not routed")
}

func TestOTAImageKeyHandlers_BoardKeyIsPerTenant(t *testing.T) {
	h, _ := crossTenantHandlerContext(t)
	router := otaImageRouter(h)
	base := "/api/v1/ota-image-keys/" + otaTestBoard

	serve := func(method, path string, body interface{}, tenant string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, tenantIdentityRequest(t, method, path, body, tenant))
		return w
	}
	type publicKey struct {
		Version uint32 `json:"version"`
		Raw     []byte `json:"raw"`
	}
	export := func(tenant string) (*httptest.ResponseRecorder, publicKey) {
		t.Helper()
		w := serve(http.MethodGet, base+"/public-key?backend="+crossTenantSource, nil, tenant)
		var pk publicKey
		if w.Code == http.StatusOK {
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &pk))
		}
		return w, pk
	}

	w := serve(http.MethodPost, base, OTAImageKeyRequest{Backend: crossTenantSource, Algorithm: "ES256"}, crossTenantA)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	w, keyA := export(crossTenantA)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = serve(http.MethodPost, base+"/rotate", OTAImageKeyRequest{Backend: crossTenantSource}, crossTenantB)
	assert.Equal(t, http.StatusNotFound, w.Code, "tenant B rotates tenant A's board key: %s", w.Body.String())
	digest := sha256.Sum256([]byte("firmware image"))
	w = serve(http.MethodPost, base+"/sign", OTAImageSignRequest{
		Backend: crossTenantSource, Data: digest[:], DataIsDigest: true,
	}, crossTenantB)
	assert.Equal(t, http.StatusNotFound, w.Code, "tenant B signs with tenant A's board key: %s", w.Body.String())
	w, _ = export(crossTenantB)
	assert.Equal(t, http.StatusNotFound, w.Code, "tenant B exports tenant A's board key: %s", w.Body.String())

	w = serve(http.MethodPost, base, OTAImageKeyRequest{Backend: crossTenantSource, Algorithm: "ES256"}, crossTenantB)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	w, keyB := export(crossTenantB)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.NotEqual(t, keyA.Raw, keyB.Raw, "each tenant has its own key for the same board")

	w, again := export(crossTenantA)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, uint32(1), again.Version)
	assert.Equal(t, keyA.Raw, again.Raw, "tenant B's create did not replace tenant A's key")
}

// TestOTAImageKeyHandlers_PairFields checks that each field of a key pair goes
// from the body, or the query of an export, to the service, and that each
// field of a pair's answer has its name in the response.
func TestOTAImageKeyHandlers_PairFields(t *testing.T) {
	pqBackend, levels, lmsType, lmotsType := "pq-store", uint32(3), "LMS_SHA256_M32_H10", "LMOTS_SHA256_N32_W4"
	wantKey := &transport.OTAImageKeyRequest{
		Backend: "software", BoardID: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumBackend: &pqBackend, HSSLevels: &levels,
		LMSType: &lmsType, LMOTSType: &lmotsType,
	}

	var keyBody OTAImageKeyRequest
	require.NoError(t, json.Unmarshal([]byte(`{
		"backend": "software", "algorithm": "ECDSA-SHA256+HSS-LMS",
		"post_quantum_backend": "pq-store", "hss_levels": 3,
		"lms_type": "LMS_SHA256_M32_H10", "lmots_type": "LMOTS_SHA256_N32_W4"}`), &keyBody))
	assert.Equal(t, wantKey, keyBody.serviceRequest(keyBody.Backend, "cm4"))

	keyQuery, err := otaImageKeyQuery(url.Values{
		"backend": {"software"}, "algorithm": {"ECDSA-SHA256+HSS-LMS"},
		"post_quantum_backend": {"pq-store"}, "hss_levels": {"3"},
		"lms_type": {"LMS_SHA256_M32_H10"}, "lmots_type": {"LMOTS_SHA256_N32_W4"},
	})
	require.NoError(t, err)
	assert.Equal(t, wantKey, keyQuery.serviceRequest(keyQuery.Backend, "cm4"))

	signBody, err := json.Marshal(map[string]any{
		"backend": "software", "data": []byte("classical-digest"),
		"data_is_digest": true, "post_quantum_data": []byte("post-quantum-data"),
	})
	require.NoError(t, err)
	var sign OTAImageSignRequest
	require.NoError(t, json.Unmarshal(signBody, &sign))
	assert.Equal(t, &transport.OTAImageSignRequest{
		Backend: "software", BoardID: "cm4", Data: []byte("classical-digest"),
		DataIsDigest: true, PostQuantumData: []byte("post-quantum-data"),
	}, sign.serviceRequest(sign.Backend, "cm4"))

	// The export and sign handlers write the service's answer as it is.
	w := httptest.NewRecorder()
	writeJSON(w, &transport.OTAImagePublicKeyResponse{
		KeyID: "ota-image-cm4", BoardID: "cm4", Version: 7,
		Raw: []byte("raw"), COSEKey: []byte("cose-key"), Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumRaw: []byte("post-quantum-raw"), PostQuantumCOSEKey: []byte("post-quantum-cose-key"),
	}, http.StatusOK)
	wantPublicKey, err := json.Marshal(map[string]any{
		"key_id": "ota-image-cm4", "board_id": "cm4", "version": 7,
		"raw": []byte("raw"), "cose_key": []byte("cose-key"), "algorithm": "ECDSA-SHA256+HSS-LMS",
		"post_quantum_raw":      []byte("post-quantum-raw"),
		"post_quantum_cose_key": []byte("post-quantum-cose-key"),
	})
	require.NoError(t, err)
	assert.JSONEq(t, string(wantPublicKey), w.Body.String())

	w = httptest.NewRecorder()
	writeJSON(w, &transport.OTAImageSignResponse{
		Signature: []byte("signature"), Algorithm: "ECDSA-SHA256+HSS-LMS", KeyVersion: 7,
		Hash: "SHA-256", PostQuantumSignature: []byte("post-quantum-signature"),
	}, http.StatusOK)
	wantSignature, err := json.Marshal(map[string]any{
		"signature": []byte("signature"), "algorithm": "ECDSA-SHA256+HSS-LMS", "key_version": 7,
		"hash": "SHA-256", "post_quantum_signature": []byte("post-quantum-signature"),
	})
	require.NoError(t, err)
	assert.JSONEq(t, string(wantSignature), w.Body.String())
}

// TestOTAImageKeyHandlers_PairRefused sends each field of a key pair on its
// own. The service refuses each one, so none is lost on the way to it.
func TestOTAImageKeyHandlers_PairRefused(t *testing.T) {
	h, _ := crossTenantHandlerContext(t)
	router := otaImageRouter(h)
	base := "/api/v1/ota-image-keys/" + otaTestBoard
	export := func(query url.Values) *httptest.ResponseRecorder {
		query.Set("backend", crossTenantSource)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, tenantIdentityRequest(t, http.MethodGet, base+"/public-key?"+query.Encode(), nil, crossTenantA))
		return w
	}

	w := serveOTA(t, router, base, OTAImageKeyRequest{Backend: crossTenantSource})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	w = export(url.Values{"algorithm": {"ES256"}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	for _, tc := range []struct {
		name  string
		value any
	}{
		{"algorithm", "ECDSA-SHA256+HSS-LMS"},
		{"post_quantum_backend", "pq-store"},
		{"post_quantum_backend", ""},
		{"hss_levels", 3},
		{"hss_levels", 0},
		{"lms_type", "LMS_SHA256_M32_H10"},
		{"lms_type", ""},
		{"lmots_type", "LMOTS_SHA256_N32_W4"},
		{"lmots_type", ""},
	} {
		t.Run(fmt.Sprintf("%s=%v", tc.name, tc.value), func(t *testing.T) {
			body := map[string]any{"backend": crossTenantSource, tc.name: tc.value}
			for _, path := range []string{"/api/v1/ota-image-keys/new-board", base + "/rotate"} {
				w := serveOTA(t, router, path, body)
				assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			}
			w := export(url.Values{tc.name: {fmt.Sprint(tc.value)}})
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		})
	}

	w = export(url.Values{"hss_levels": {"three"}})
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	for _, data := range [][]byte{[]byte("image"), {}} {
		w = serveOTA(t, router, base+"/sign", map[string]any{
			"backend": crossTenantSource, "data": []byte("image"), "post_quantum_data": data,
		})
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	}
}

// TestOTAImageKeyHandlers_ExportMalformedQuery checks that a query parameter
// that cannot be decoded is refused and not taken as left out, which would
// export the ES256 key of a board that has one.
func TestOTAImageKeyHandlers_ExportMalformedQuery(t *testing.T) {
	h, _ := crossTenantHandlerContext(t)
	router := otaImageRouter(h)
	base := "/api/v1/ota-image-keys/" + otaTestBoard
	w := serveOTA(t, router, base, OTAImageKeyRequest{Backend: crossTenantSource})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	for _, parameter := range []string{"algorithm=ECDSA%ZZ", "hss_levels=3%", "hss_levels=%zz"} {
		t.Run(parameter, func(t *testing.T) {
			r := tenantIdentityRequest(t, http.MethodGet, base+"/public-key", nil, crossTenantA)
			r.URL.RawQuery = "backend=" + url.QueryEscape(crossTenantSource) + "&" + parameter
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		})
	}
}
