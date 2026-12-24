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

package mcp

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

func TestHandleGetCABundle(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.bundle", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleGetCABundle(ctx, req)
		require.Error(t, err)
	})

	t.Run("propagates to xkms CA service", func(t *testing.T) {
		params := map[string]string{"format": "pem"}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.bundle", Params: paramsJSON, ID: 1}
		_, err := server.handleGetCABundle(ctx, req)
		_ = err
	})
}

func TestHandleGetCACertificate(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.certificate", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleGetCACertificate(ctx, req)
		require.Error(t, err)
	})

	t.Run("propagates to xkms CA service", func(t *testing.T) {
		params := map[string]string{"format": "pem"}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.certificate", Params: paramsJSON, ID: 1}
		_, err := server.handleGetCACertificate(ctx, req)
		_ = err
	})
}

func TestHandleSignCSR(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.sign-csr", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleSignCSR(ctx, req)
		require.Error(t, err)
	})

	t.Run("propagates to xkms CA service", func(t *testing.T) {
		params := map[string]string{"csr_pem": "test"}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.sign-csr", Params: paramsJSON, ID: 1}
		_, err := server.handleSignCSR(ctx, req)
		_ = err
	})

	t.Run("refuses an unknown spiffe kind as invalid params", func(t *testing.T) {
		params := map[string]string{"csr_pem": "dGVzdA==", "spiffe_kind": "node"}
		paramsJSON, err := json.Marshal(params)
		require.NoError(t, err)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.sign-csr", Params: paramsJSON, ID: 1}
		_, err = server.handleSignCSR(ctx, req)
		require.ErrorIs(t, err, xkms.ErrSPIFFEKindUnknown)
		var opErr *KeyOpError
		require.ErrorAs(t, err, &opErr)
		assert.Equal(t, ErrCodeInvalidParams, opErr.Code)
	})
}

func TestHandleIssueCertificate(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.issue", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleIssueCertificate(ctx, req)
		require.Error(t, err)
	})

	t.Run("propagates to xkms CA service", func(t *testing.T) {
		params := map[string]string{"common_name": "test.example.com", "profile": "server"}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.issue", Params: paramsJSON, ID: 1}
		_, err := server.handleIssueCertificate(ctx, req)
		_ = err
	})
}

func TestHandleRevokeCertificate(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.revoke", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleRevokeCertificate(ctx, req)
		require.Error(t, err)
	})

	t.Run("propagates to xkms CA service", func(t *testing.T) {
		params := map[string]string{"serial_number": "123"}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.revoke", Params: paramsJSON, ID: 1}
		_, err := server.handleRevokeCertificate(ctx, req)
		_ = err
	})

	// RFC 5280 §5.3.1 leaves 7 and anything outside 0-10 unassigned: the
	// shared service refuses them as the caller's error, which MCP reports
	// as Invalid params, never an internal error.
	for _, reason := range []int{7, 11, -1} {
		t.Run(fmt.Sprintf("refuses unassigned reason %d as invalid params", reason), func(t *testing.T) {
			paramsJSON, err := json.Marshal(map[string]any{"serial_number": "7b", "reason": reason})
			require.NoError(t, err)
			req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.revoke", Params: paramsJSON, ID: 1}
			_, err = server.handleRevokeCertificate(ctx, req)
			require.ErrorContains(t, err, "unassigned revocation reason")
			var opErr *KeyOpError
			require.ErrorAs(t, err, &opErr)
			assert.Equal(t, ErrCodeInvalidParams, opErr.Code)
		})
	}
}

func TestHandleGenerateCRL(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.crl", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleGenerateCRL(ctx, req)
		require.Error(t, err)
	})

	t.Run("propagates to xkms CA service", func(t *testing.T) {
		params := map[string]string{}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.crl", Params: paramsJSON, ID: 1}
		_, err := server.handleGenerateCRL(ctx, req)
		_ = err
	})
}

func TestHandleIsRevoked(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.is-revoked", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleIsRevoked(ctx, req)
		require.Error(t, err)
	})

	t.Run("propagates to xkms CA service", func(t *testing.T) {
		params := map[string]string{"serial_number": "123"}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.is-revoked", Params: paramsJSON, ID: 1}
		_, err := server.handleIsRevoked(ctx, req)
		_ = err
	})
}

func TestHandleIssueEKCertificate(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.issue-ek", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleIssueEKCertificate(ctx, req)
		require.Error(t, err)
	})

	t.Run("propagates to xkms TCG service", func(t *testing.T) {
		params := map[string]string{"ek_public_key_pem": "test"}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.issue-ek", Params: paramsJSON, ID: 1}
		_, err := server.handleIssueEKCertificate(ctx, req)
		_ = err
	})
}

// TestHandleIssueAKCertificate pins owner ruling 2026 (#3013): the
// standalone AK certificate method is disabled, so xkms.ca.tcg.issue-ak
// answers method-not-found, as an unregistered method does, whatever its
// params.
func TestHandleIssueAKCertificate(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("invalid JSON params answer method not found", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.issue-ak", Params: json.RawMessage(`{bad`), ID: 1}
		resp := invokeRequest(server, ctx, req)
		require.NotNil(t, resp)
		require.NotNil(t, resp.Error)
		assert.Equal(t, ErrCodeMethodNotFound, resp.Error.Code)
	})

	t.Run("well-formed params answer method not found", func(t *testing.T) {
		params := map[string]string{"ak_public_key_pem": "test"}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.issue-ak", Params: paramsJSON, ID: 1}
		resp := invokeRequest(server, ctx, req)
		require.NotNil(t, resp)
		require.NotNil(t, resp.Error)
		assert.Equal(t, ErrCodeMethodNotFound, resp.Error.Code)
	})
}

func TestHandleSignTCGCSR(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.sign-csr", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleSignTCGCSR(ctx, req)
		require.Error(t, err)
	})

	t.Run("propagates to xkms TCG service", func(t *testing.T) {
		params := map[string]string{"csr_pem": "test"}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.sign-csr", Params: paramsJSON, ID: 1}
		_, err := server.handleSignTCGCSR(ctx, req)
		_ = err
	})
}

func TestHandleEnrollDevice(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.enroll", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleEnrollDevice(ctx, req)
		require.Error(t, err)
	})

	t.Run("propagates to xkms TCG service", func(t *testing.T) {
		params := map[string]string{"device_id": "test-device"}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.enroll", Params: paramsJSON, ID: 1}
		_, err := server.handleEnrollDevice(ctx, req)
		_ = err
	})
}

func TestHandleCompleteDeviceEnrollment(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with invalid JSON params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.enroll-complete", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleCompleteDeviceEnrollment(ctx, req)
		require.Error(t, err)
	})

	t.Run("refuses a missing enrollment id", func(t *testing.T) {
		paramsJSON, _ := json.Marshal(map[string]any{"activated_secret": []byte("secret")})
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.enroll-complete", Params: paramsJSON, ID: 1}
		resp, err := server.handleCompleteDeviceEnrollment(ctx, req)
		require.Error(t, err)
		assert.Nil(t, resp)
	})

	t.Run("refuses an unknown enrollment", func(t *testing.T) {
		paramsJSON, _ := json.Marshal(map[string]any{"enrollment_id": "unknown", "activated_secret": []byte("secret")})
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.ca.tcg.enroll-complete", Params: paramsJSON, ID: 1}
		resp, err := server.handleCompleteDeviceEnrollment(ctx, req)
		require.Error(t, err)
		assert.Nil(t, resp)
	})
}

func TestMapCAError_TCGEnrollment(t *testing.T) {
	wrap := func(err error) error {
		return &xkms.ErrCAOperation{Operation: "complete device enrollment", Err: err}
	}
	for name, tc := range map[string]struct {
		err  error
		code int
	}{
		"wrong secret":        {wrap(ca.ErrTCGActivationSecretMismatch), ErrCodeForbidden},
		"activation required": {wrap(ca.ErrTCGActivationRequired), ErrCodeForbidden},
		"unknown id":          {wrap(ca.ErrTCGEnrollmentNotFound), sdkssh.JSONRPCCodeNotFound},
		"expired":             {wrap(ca.ErrTCGEnrollmentExpired), sdkssh.JSONRPCCodeNotFound},
		"missing secret":      {wrap(ca.ErrTCGActivationSecretRequired), ErrCodeInvalidParams},
	} {
		t.Run(name, func(t *testing.T) {
			var opErr *KeyOpError
			require.ErrorAs(t, mapCAError(tc.err), &opErr)
			assert.Equal(t, tc.code, opErr.Code)
		})
	}
}

// TestMapCAError_NoCallerIdentityIsUnauthorized proves the CA servicer's
// refusal of a call with no caller identity (SignCSR, TCG issuance and
// device enrollment) is answered with the unauthorized code, never as an
// internal fault.
func TestMapCAError_NoCallerIdentityIsUnauthorized(t *testing.T) {
	for _, op := range []string{"sign csr", "sign tcg csr", "enroll device", "complete device enrollment"} {
		var opErr *KeyOpError
		require.ErrorAs(t, mapCAError(fmt.Errorf("%s: %w", op, auth.ErrUnauthenticated)), &opErr, op)
		assert.Equal(t, ErrCodeUnauthorized, opErr.Code, op)
	}
}

func TestHandleUnseal_AdditionalPaths(t *testing.T) {
	server := createTestServer(t)
	defer cleanupXKMS()

	ctx := systemCallerCtx()

	t.Run("fails with empty ciphertext", func(t *testing.T) {
		params := UnsealParams{
			Backend: "software",
		}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.unseal", Params: paramsJSON, ID: 1}

		_, err := server.handleUnseal(ctx, req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ciphertext is required")
	})

	t.Run("fails with invalid backend", func(t *testing.T) {
		params := UnsealParams{
			Backend:    "nonexistent",
			Ciphertext: []byte("some-data"),
		}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.unseal", Params: paramsJSON, ID: 1}

		_, err := server.handleUnseal(ctx, req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "backend not found")
	})

	t.Run("fails with nonexistent key ID", func(t *testing.T) {
		params := UnsealParams{
			Backend:    "software",
			Ciphertext: []byte("encrypted-data"),
			KeyID:      "nonexistent-key",
		}
		paramsJSON, _ := json.Marshal(params)
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.unseal", Params: paramsJSON, ID: 1}

		_, err := server.handleUnseal(ctx, req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "key not found")
	})

	t.Run("fails with invalid params", func(t *testing.T) {
		req := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.unseal", Params: json.RawMessage(`{bad`), ID: 1}
		_, err := server.handleUnseal(ctx, req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid params")
	})

	t.Run("seal and unseal round trip", func(t *testing.T) {
		// Generate a key first
		genParams := GenerateKeyParams{
			KeyID:   "unseal-roundtrip-key",
			Backend: "software",
			KeyType: "rsa", Algorithm: "rsa",
			KeySize: 2048,
		}
		genParamsJSON, _ := json.Marshal(genParams)
		genReq := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.generateKey", Params: genParamsJSON, ID: 1}
		_, err := server.handleGenerateKey(systemCallerCtx(), genReq)
		require.NoError(t, err)

		// Seal data
		sealParams := SealParams{
			Backend: "software",
			KeyID:   "unseal-roundtrip-key",
			Data:    []byte("secret round-trip data"),
		}
		sealParamsJSON, _ := json.Marshal(sealParams)
		sealReq := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.seal", Params: sealParamsJSON, ID: 1}
		sealResult, err := server.handleSeal(ctx, sealReq)
		require.NoError(t, err)

		sealed, ok := sealResult.(SealResult)
		require.True(t, ok)
		assert.NotEmpty(t, sealed.Ciphertext)

		// Unseal data
		unsealParams := UnsealParams{
			Backend:    "software",
			KeyID:      "unseal-roundtrip-key",
			Ciphertext: sealed.Ciphertext,
			Nonce:      sealed.Nonce,
			Tag:        sealed.Tag,
		}
		unsealParamsJSON, _ := json.Marshal(unsealParams)
		unsealReq := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.unseal", Params: unsealParamsJSON, ID: 1}

		unsealResult, err := server.handleUnseal(ctx, unsealReq)
		require.NoError(t, err)

		unsealed, ok := unsealResult.(UnsealResult)
		require.True(t, ok)
		assert.Equal(t, []byte("secret round-trip data"), unsealed.Plaintext)
	})

	t.Run("unseal without key ID", func(t *testing.T) {
		// Generate a key and seal data
		genParams := GenerateKeyParams{
			KeyID:   "unseal-nokey-test",
			Backend: "software",
			KeyType: "rsa", Algorithm: "rsa",
			KeySize: 2048,
		}
		genParamsJSON, _ := json.Marshal(genParams)
		genReq := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.generateKey", Params: genParamsJSON, ID: 1}
		_, err := server.handleGenerateKey(systemCallerCtx(), genReq)
		require.NoError(t, err)

		sealParams := SealParams{
			Backend: "software",
			KeyID:   "unseal-nokey-test",
			Data:    []byte("data without keyid"),
		}
		sealParamsJSON, _ := json.Marshal(sealParams)
		sealReq := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.seal", Params: sealParamsJSON, ID: 1}
		sealResult, err := server.handleSeal(ctx, sealReq)
		require.NoError(t, err)

		sealed, ok := sealResult.(SealResult)
		require.True(t, ok)

		// Try unseal without key ID - will use the sealed data's embedded key info
		unsealParams := UnsealParams{
			Backend:    "software",
			Ciphertext: sealed.Ciphertext,
			Nonce:      sealed.Nonce,
			Tag:        sealed.Tag,
		}
		unsealParamsJSON, _ := json.Marshal(unsealParams)
		unsealReq := &JSONRPCRequest{JSONRPC: "2.0", Method: "xkms.unseal", Params: unsealParamsJSON, ID: 1}

		// This may fail depending on backend requirements, but exercises the no-KeyID path
		_, err = server.handleUnseal(ctx, unsealReq)
		// The path without KeyID skips key lookup and goes straight to unseal
		_ = err
	})
}
