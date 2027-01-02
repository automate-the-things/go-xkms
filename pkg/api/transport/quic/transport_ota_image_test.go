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

package quic

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

const otaBadBoard = "Bad--Board"

// newOTAImageQUICServer answers the OTA image-key routes the way the xkmsd
// QUIC server does: a malformed board id is a 400, any other board gets a
// response naming its key.
func newOTAImageQUICServer(t *testing.T) *Transport {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeOTAJSON(t, w, http.StatusOK, transport.HealthResponse{Status: "ok"})
	})
	mux.HandleFunc("/api/v1/ota-image-keys/", func(w http.ResponseWriter, r *http.Request) {
		if board, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/ota-image-keys/"), "/public-key"); ok {
			require.Equal(t, http.MethodGet, r.Method)
			require.Equal(t, "software", r.URL.Query().Get("backend"))
			if board == otaBadBoard {
				writeOTAJSON(t, w, http.StatusBadRequest, map[string]string{"error": "invalid board id"})
				return
			}
			writeOTAJSON(t, w, http.StatusOK, transport.OTAImagePublicKeyResponse{
				KeyID: "ota-image-" + board, BoardID: board, Version: 2,
				Raw: make([]byte, 64), COSEKey: []byte{0xa5},
			})
			return
		}
		require.Equal(t, http.MethodPost, r.Method)
		var body struct {
			Backend string `json:"backend"`
			Data    []byte `json:"data"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		require.Equal(t, "software", body.Backend)

		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/ota-image-keys/")
		board, action, _ := strings.Cut(rest, "/")
		if board == otaBadBoard {
			writeOTAJSON(t, w, http.StatusBadRequest, map[string]string{"error": "invalid board id"})
			return
		}
		switch action {
		case "":
			writeOTAJSON(t, w, http.StatusOK, transport.GenerateKeyResponse{KeyID: "ota-image-" + board})
		case "rotate":
			writeOTAJSON(t, w, http.StatusOK, transport.RotateKeyResponse{KeyID: "ota-image-" + board, KeyVersion: 2})
		case "sign":
			require.Equal(t, []byte("image"), body.Data)
			writeOTAJSON(t, w, http.StatusOK, transport.OTAImageSignResponse{Signature: []byte("sig"), KeyVersion: 2})
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return &Transport{
		config:     transport.DefaultConfig(),
		httpClient: srv.Client(),
		baseURL:    srv.URL,
		connected:  true,
	}
}

func writeOTAJSON(t *testing.T, w http.ResponseWriter, status int, v interface{}) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	require.NoError(t, json.NewEncoder(w).Encode(v))
}

func TestOTAImageKey_QUIC(t *testing.T) {
	tr := newOTAImageQUICServer(t)
	ctx := context.Background()

	created, err := tr.CreateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, "ota-image-cm4", created.KeyID)

	rotated, err := tr.RotateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), rotated.KeyVersion)

	signed, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{Backend: "software", BoardID: "cm4", Data: []byte("image")})
	require.NoError(t, err)
	assert.Equal(t, []byte("sig"), signed.Signature)
	assert.Equal(t, uint32(2), signed.KeyVersion)
}

func TestOTAImageKey_QUIC_ExportPublicKey(t *testing.T) {
	tr := newOTAImageQUICServer(t)

	got, err := tr.ExportOTAImagePublicKey(context.Background(), &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, "ota-image-cm4", got.KeyID)
	assert.Equal(t, "cm4", got.BoardID)
	assert.Equal(t, uint32(2), got.Version)
	assert.Len(t, got.Raw, 64)
	assert.Equal(t, []byte{0xa5}, got.COSEKey)

	_, err = tr.ExportOTAImagePublicKey(context.Background(), &transport.OTAImageKeyRequest{Backend: "software", BoardID: otaBadBoard})
	assert.Error(t, err)
}

func TestOTAImageKey_QUIC_InvalidBoard(t *testing.T) {
	tr := newOTAImageQUICServer(t)
	ctx := context.Background()

	calls := map[string]func() error{
		"create": func() error {
			_, err := tr.CreateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: otaBadBoard})
			return err
		},
		"rotate": func() error {
			_, err := tr.RotateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: otaBadBoard})
			return err
		},
		"sign": func() error {
			_, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{Backend: "software", BoardID: otaBadBoard, Data: []byte("image")})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err := call()
			var msgErr *errs.Message
			require.True(t, errors.As(err, &msgErr), "error %T is not an errs.Message", err)
			assert.Contains(t, msgErr.Error(), "invalid board id")
		})
	}
}

// TestOTAImageKey_QUIC_ClassicalLeavesPairFieldsOut checks that a request for a
// single key names no field of a pair on the wire.
func TestOTAImageKey_QUIC_ClassicalLeavesPairFieldsOut(t *testing.T) {
	req := &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4", Algorithm: "ES256"}
	assert.Equal(t, map[string]any{"backend": "software", "algorithm": "ES256"}, otaImageKeyBody(req))
	assert.Equal(t, "?algorithm=ES256&backend=software", otaImageKeyQuery(req))
}

func TestOTAImageKey_QUIC_PairFields(t *testing.T) {
	t.Run("values", func(t *testing.T) {
		checkOTAPairFields(t, "pq-store", 3, "LMS_SHA256_M32_H10", "LMOTS_SHA256_N32_W4", []byte("post-quantum-data"))
	})
	t.Run("zero values", func(t *testing.T) {
		checkOTAPairFields(t, "", 0, "", "", []byte{})
	})
}

// checkOTAPairFields sends every field of a pair, with the values given,
// and checks that each one arrives, and that each field of the answer does.
func checkOTAPairFields(t *testing.T, pqBackend string, levels uint32, lmsType, lmotsType string, pqData []byte) {
	t.Helper()
	const base = "/api/v1/ota-image-keys/cm4"
	bodies := make(chan map[string]any, 3)
	queries := make(chan url.Values, 2)
	mux := http.NewServeMux()
	answer := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			bodies <- body
			writeOTAJSON(t, w, http.StatusOK, v)
		}
	}
	mux.HandleFunc("POST "+base, answer(transport.GenerateKeyResponse{}))
	mux.HandleFunc("POST "+base+"/rotate", answer(transport.RotateKeyResponse{}))
	mux.HandleFunc("POST "+base+"/sign", answer(map[string]any{
		"signature": []byte("signature"), "algorithm": "ECDSA-SHA256+HSS-LMS", "key_version": 7,
		"hash": "SHA-256", "post_quantum_signature": []byte("post-quantum-signature"),
	}))
	mux.HandleFunc("GET "+base+"/public-key", func(w http.ResponseWriter, r *http.Request) {
		queries <- r.URL.Query()
		writeOTAJSON(t, w, http.StatusOK, map[string]any{
			"key_id": "ota-image-cm4", "board_id": "cm4", "version": 7,
			"raw": []byte("raw"), "cose_key": []byte("cose-key"), "algorithm": "ECDSA-SHA256+HSS-LMS",
			"post_quantum_raw":      []byte("post-quantum-raw"),
			"post_quantum_cose_key": []byte("post-quantum-cose-key"),
		})
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	tr := &Transport{
		config:     transport.DefaultConfig(),
		httpClient: srv.Client(),
		baseURL:    srv.URL,
		connected:  true,
	}
	ctx := context.Background()

	keyReq := &transport.OTAImageKeyRequest{
		Backend: "software", BoardID: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumBackend: &pqBackend, HSSLevels: &levels,
		LMSType: &lmsType, LMOTSType: &lmotsType,
	}
	_, err := tr.CreateOTAImageKey(ctx, keyReq)
	require.NoError(t, err)
	_, err = tr.RotateOTAImageKey(ctx, keyReq)
	require.NoError(t, err)
	exported, err := tr.ExportOTAImagePublicKey(ctx, keyReq)
	require.NoError(t, err)
	assert.Equal(t, &transport.OTAImagePublicKeyResponse{
		KeyID: "ota-image-cm4", BoardID: "cm4", Version: 7,
		Raw: []byte("raw"), COSEKey: []byte("cose-key"), Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumRaw: []byte("post-quantum-raw"), PostQuantumCOSEKey: []byte("post-quantum-cose-key"),
	}, exported)
	signed, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{
		Backend: "software", BoardID: "cm4", Data: []byte("classical-digest"),
		DataIsDigest: true, PostQuantumData: pqData,
	})
	require.NoError(t, err)
	assert.Equal(t, &transport.OTAImageSignResponse{
		Signature: []byte("signature"), Algorithm: "ECDSA-SHA256+HSS-LMS", KeyVersion: 7,
		Hash: "SHA-256", PostQuantumSignature: []byte("post-quantum-signature"),
	}, signed)

	require.Len(t, bodies, 3)
	for range 2 {
		assert.Equal(t, map[string]any{
			"backend": "software", "algorithm": "ECDSA-SHA256+HSS-LMS",
			"post_quantum_backend": pqBackend, "hss_levels": float64(levels),
			"lms_type": lmsType, "lmots_type": lmotsType,
		}, <-bodies)
	}
	assert.Equal(t, map[string]any{
		"backend": "software", "data_is_digest": true,
		"data":              base64.StdEncoding.EncodeToString([]byte("classical-digest")),
		"post_quantum_data": base64.StdEncoding.EncodeToString(pqData),
	}, <-bodies)
	require.Len(t, queries, 2, "the export, and the one before the sign request")
	assert.Equal(t, url.Values{
		"backend": {"software"}, "algorithm": {"ECDSA-SHA256+HSS-LMS"},
		"post_quantum_backend": {pqBackend}, "hss_levels": {strconv.FormatUint(uint64(levels), 10)},
		"lms_type": {lmsType}, "lmots_type": {lmotsType},
	}, <-queries)
	assert.Equal(t, url.Values{"backend": {"software"}, "algorithm": {"ECDSA-SHA256+HSS-LMS"}}, <-queries)
}

// TestOTAImageKey_QUIC_ServerWithoutPairs checks that a server that ignores the
// fields of a pair makes, rotates and uses no key for a pair's request, and
// that its classical answer is not returned.
func TestOTAImageKey_QUIC_ServerWithoutPairs(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			writeOTAJSON(t, w, http.StatusOK, transport.HealthResponse{Status: "ok"})
			return
		}
		calls.Add(1)
		writeOTAJSON(t, w, http.StatusOK, map[string]any{
			"raw": []byte("raw"), "cose_key": []byte("cose-key"), "signature": []byte("signature"),
		})
	}))
	t.Cleanup(srv.Close)
	tr := &Transport{config: transport.DefaultConfig(), httpClient: srv.Client(), baseURL: srv.URL, connected: true}
	ctx := context.Background()
	levels := uint32(1)

	for _, algorithm := range []string{"", "ES256"} {
		req := &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4", Algorithm: algorithm, HSSLevels: &levels}
		created, err := tr.CreateOTAImageKey(ctx, req)
		assert.ErrorIs(t, err, transport.ErrInvalidRequest)
		assert.Nil(t, created)
		rotated, err := tr.RotateOTAImageKey(ctx, req)
		assert.ErrorIs(t, err, transport.ErrInvalidRequest)
		assert.Nil(t, rotated)
		exported, err := tr.ExportOTAImagePublicKey(ctx, req)
		assert.ErrorIs(t, err, transport.ErrInvalidRequest)
		assert.Nil(t, exported)
	}
	assert.Zero(t, calls.Load(), "a request without the pair's name is not sent")

	exported, err := tr.ExportOTAImagePublicKey(ctx, &transport.OTAImageKeyRequest{
		Backend: "software", BoardID: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS", HSSLevels: &levels,
	})
	assert.ErrorIs(t, err, transport.ErrInvalidResponse)
	assert.Nil(t, exported)
	signed, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{
		Backend: "software", BoardID: "cm4", Data: []byte("image"), PostQuantumData: []byte("image"),
	})
	assert.ErrorIs(t, err, transport.ErrInvalidResponse)
	assert.Nil(t, signed)
	assert.Equal(t, int32(2), calls.Load(), "two exports, and no request to sign")
}
