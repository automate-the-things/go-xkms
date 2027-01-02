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

package xkms_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// transportAnswers sends req through REST, gRPC and MCP and returns the REST
// status and body, the gRPC status and the MCP error.
func transportAnswers(t *testing.T, svc *xkms.XKMSService, req *transport.SignRequest) (*httptest.ResponseRecorder, *status.Status, *mcp.KeyOpError) {
	t.Helper()
	ctx := context.Background()

	handlers := rest.NewHandlerContext("test")
	handlers.SetXKMSService(svc)
	router := chi.NewRouter()
	router.Post("/keys/{id}/sign", handlers.SignHandler)
	body, err := json.Marshal(rest.SignRequest{Backend: req.Backend, Data: req.Data, Hash: req.Hash, Padding: req.Padding, SaltLength: req.SaltLength, DataIsDigest: req.DataIsDigest})
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/keys/"+req.KeyID+"/sign", bytes.NewReader(body)))

	_, err = grpc.NewService(nil, nil, svc).Sign(ctx, &pb.SignRequest{
		Backend: req.Backend, KeyId: req.KeyID, Data: req.Data, Hash: req.Hash, Padding: req.Padding, SaltLength: int32(req.SaltLength), DataIsDigest: req.DataIsDigest,
	})
	require.Error(t, err)
	grpcStatus, ok := status.FromError(err)
	require.True(t, ok, "not a gRPC status: %v", err)

	server, err := mcp.NewServer(&mcp.Config{XKMSService: svc, Authenticator: auth.NewNoOpAuthenticator()})
	require.NoError(t, err)
	params, err := json.Marshal(mcp.SignParams{KeyID: req.KeyID, Backend: req.Backend, Data: req.Data, Hash: req.Hash, Padding: req.Padding, SaltLength: req.SaltLength, DataIsDigest: req.DataIsDigest})
	require.NoError(t, err)
	_, err = server.InvokeMethod(ctx, "xkms.sign", params)
	var mcpErr *mcp.KeyOpError
	require.ErrorAs(t, err, &mcpErr)
	return recorder, grpcStatus, mcpErr
}

// TestPhoneKey_RefusedOptionIsTheCallersError checks that an option a phone
// key refuses is a validation error with its reason, and that REST, gRPC and
// MCP answer it as a bad argument that carries the reason.
func TestPhoneKey_RefusedOptionIsTheCallersError(t *testing.T) {
	for name, req := range map[string]*transport.SignRequest{
		"hash for an EdDSA key":      {KeyID: "EdDSA", Hash: "SHA-256"},
		"other hash, ES384":          {KeyID: "ES384", Hash: "SHA-256"},
		"other hash, RS256":          {KeyID: "RS256", Hash: "SHA-512"},
		"PSS padding, RS256":         {KeyID: "RS256", Hash: "SHA-256", Padding: "pss"},
		"PKCS#1 v1.5 padding, PS256": {KeyID: "PS256", Hash: "SHA-256"},
		"salt length, PS256":         {KeyID: "PS256", Hash: "SHA-256", Padding: "pss", SaltLength: 20},
		"digest, ES256":              {KeyID: "ES256", Hash: "SHA-256", DataIsDigest: true, Data: make([]byte, 32)},
	} {
		t.Run(name, func(t *testing.T) {
			svc, device := setupPhoneService(t)
			req.Backend = "phone"
			if req.Data == nil {
				req.Data = []byte("a message")
			}
			requireCallersError(t, svc, req)
			assert.Empty(t, device.signed, "a refused option reached the phone")
		})
	}
}

// TestPhoneKey_PhoneRefusesAlgorithm checks that the phone's own refusal of an
// algorithm is answered with its reason, as an option the backend refuses.
func TestPhoneKey_PhoneRefusesAlgorithm(t *testing.T) {
	svc, device := setupPhoneService(t)
	device.answer = func(req *pairingproto.Request) (*pairingproto.Response, error) {
		return &pairingproto.Response{JSONRPC: pairingproto.JSONRPCVersion, ID: req.ID, Error: &pairingproto.RPCError{Code: pairingproto.ErrorCodeUnsupportedAlg, Message: "unsupported algorithm"}}, nil
	}
	requireCallersError(t, svc, &transport.SignRequest{Backend: "phone", KeyID: "RS256", Data: []byte("a message")})
	assert.Len(t, device.signed, 4, "each request reaches the phone")
}

// requireCallersError checks that svc refuses req with a validation error
// that keeps backend.ErrInvalidAlgorithm, and that REST, gRPC and MCP answer
// it as a bad argument with the error's detail.
func requireCallersError(t *testing.T, svc *xkms.XKMSService, req *transport.SignRequest) {
	t.Helper()
	_, err := svc.Sign(context.Background(), req)
	var validation *xkms.ErrValidation
	require.ErrorAs(t, err, &validation)
	require.ErrorIs(t, err, backend.ErrInvalidAlgorithm)
	assert.NotErrorIs(t, err, xkms.ErrSigningFailed)

	restAnswer, grpcAnswer, mcpAnswer := transportAnswers(t, svc, req)
	assert.Equal(t, http.StatusBadRequest, restAnswer.Code)
	var restBody rest.ErrorResponse
	require.NoError(t, json.Unmarshal(restAnswer.Body.Bytes(), &restBody))
	assert.Equal(t, validation.Detail, restBody.Message)
	assert.Equal(t, codes.InvalidArgument, grpcAnswer.Code())
	assert.Equal(t, validation.Detail, grpcAnswer.Message())
	assert.Equal(t, mcp.ErrCodeInvalidParams, mcpAnswer.Code)
	assert.Contains(t, mcpAnswer.Error(), validation.Detail)
}

// TestPhoneKey_PhoneFailureStaysInternal checks that a dropped connection, a
// failure the phone reports and a reply signed with another algorithm than
// the one asked for are no fault of the caller on any transport.
func TestPhoneKey_PhoneFailureStaysInternal(t *testing.T) {
	for name, answer := range map[string]func(*pairingproto.Request) (*pairingproto.Response, error){
		"connection dropped": func(*pairingproto.Request) (*pairingproto.Response, error) {
			return nil, errors.New("test: link lost")
		},
		"phone fails": func(req *pairingproto.Request) (*pairingproto.Response, error) {
			return &pairingproto.Response{JSONRPC: pairingproto.JSONRPCVersion, ID: req.ID, Error: &pairingproto.RPCError{Code: -32603, Message: "internal error"}}, nil
		},
		"signed with another algorithm": func(req *pairingproto.Request) (*pairingproto.Response, error) {
			result, err := json.Marshal(pairingproto.LocalSignResult{Signature: []byte("signature"), Algorithm: "RS512"})
			return &pairingproto.Response{JSONRPC: pairingproto.JSONRPCVersion, ID: req.ID, Result: json.RawMessage(result)}, err
		},
	} {
		for _, keyID := range []string{"RS256", "EdDSA"} {
			t.Run(name+", "+keyID, func(t *testing.T) {
				svc, device := setupPhoneService(t)
				device.answer = answer
				req := &transport.SignRequest{Backend: "phone", KeyID: keyID, Data: []byte("a message")}

				_, err := svc.Sign(context.Background(), req)
				require.ErrorIs(t, err, xkms.ErrSigningFailed)

				restAnswer, grpcAnswer, mcpAnswer := transportAnswers(t, svc, req)
				assert.Equal(t, http.StatusInternalServerError, restAnswer.Code)
				assert.Equal(t, codes.Internal, grpcAnswer.Code())
				assert.Equal(t, mcp.ErrCodeInternalError, mcpAnswer.Code)
				assert.Len(t, device.signed, 4, "each request reaches the phone")
			})
		}
	}
}
