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

package pairingproto

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
	"github.com/jeremyhahn/go-xkms/pkg/vaultkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// usb_vault_vectors.json is the SHARED vector file for the USB vault verbs
// (SPEC row password-vault-usb, #2730): xkey-android's Kotlin side asserts the
// same inputs produce the same bytes, as it does for the #129 attestation
// vectors in attest_vectors_test.go.
//
// Unlike those literals, this file is generated, by the production functions:
// the JSON-RPC envelope (NewRequest, EncodeRequest, EncodeResponse,
// EncodeErrorResponse), the transport request and response types, the vault
// error codes (VaultErrorCode over the embedded vault's refusals) and the key
// factor derivation (vaultkey.Open, Check, Fingerprint). Nothing in it is
// hand-written. TestUSBVaultVectorsMatchTheCommittedFile regenerates it and
// fails when the committed file differs, so it cannot drift from the code. A
// difference is a wire change: regenerate only on purpose, with
//
//	go test ./pkg/pairingproto -run TestUSBVaultVectors -args -update-usb-vault-vectors
//
// and the xkey-android side moves with it.
//
// The file holds no secret. Its only key material is the published RFC 5903
// section 8.1 P-256 ECDH test keys, and only their public halves: the Kotlin
// side takes the private scalars from the RFC. The passphrases, the recovery
// codes and the passkey PRF output are visibly fake placeholders.
const usbVaultVectorsPath = "testdata/usb_vault_vectors.json"

var updateUSBVaultVectors = flag.Bool("update-usb-vault-vectors", false,
	"rewrite "+usbVaultVectorsPath+" from the production functions")

// RFC 5903 section 8.1 (256-bit random ECP group): the initiator's and the
// responder's private scalars and public points, and the shared secret's x.
const (
	rfc5903I    = "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433"
	rfc5903GIX  = "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180"
	rfc5903GIY  = "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3"
	rfc5903R    = "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53"
	rfc5903GRX  = "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
	rfc5903GRY  = "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab"
	rfc5903GIRX = "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de"
)

// Fixed inputs. None is a real credential.
const (
	usbVecPassphrase    = "example-passphrase-not-a-secret"
	usbVecNewPassphrase = "example-passphrase-rotated"
	// staticpw's grouped base32 recovery code shape for 20 zero bytes.
	usbVecRecoveryCode = "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"
	// The code a recovery returns in place of the one it spends.
	usbVecNewRecoveryCode = "BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB"
	usbVecRPID            = "example.com"
	usbVecCreatedAt       = "2026-01-01T00:00:00Z"

	usbVecFactorPassphrase = "00000000-0000-4000-8000-000000000001"
	usbVecFactorPasskey    = "00000000-0000-4000-8000-000000000002"
	usbVecFactorKey        = "00000000-0000-4000-8000-000000000003"
)

// usbVaultVectors is the file's shape. Each message's "json" is the exact
// plaintext a conforming implementation sends or receives (UTF-8 of the
// string); key material and derived values are hex. Messages are not hex:
// the secret scanner decodes hex and would read the transport's field names
// (key_check, key_challenge) as credentials.
type usbVaultVectors struct {
	Description string          `json:"description"`
	Source      string          `json:"source"`
	RFC5903     usbVecRFC5903   `json:"rfc5903"`
	KeyFactor   usbVecKeyFactor `json:"key_factor"`
	Requests    []usbVecMessage `json:"requests"`
	Responses   []usbVecMessage `json:"responses"`
	Errors      []usbVecError   `json:"errors"`
}

type usbVecRFC5903 struct {
	Section        string `json:"section"`
	Curve          string `json:"curve"`
	InitiatorPKIX  string `json:"initiator_public_pkix"`
	ResponderPKIX  string `json:"responder_public_pkix"`
	SharedSecretX  string `json:"shared_x"`
	InitiatorRole  string `json:"initiator_role"`
	ResponderRoles string `json:"responder_role"`
}

type usbVecKeyFactor struct {
	Algorithm   string `json:"algorithm"`
	Fingerprint string `json:"fingerprint"`
	Challenge   string `json:"challenge_pkix"`
	Check       string `json:"check"`
}

type usbVecMessage struct {
	Name   string `json:"name"`
	Method string `json:"method"`
	ID     uint64 `json:"id"`
	JSON   string `json:"json"`
}

type usbVecError struct {
	Name    string `json:"name"`
	Code    int    `json:"code"`
	Message string `json:"message"`
	ID      uint64 `json:"id"`
	JSON    string `json:"json"`
}

// rfc5903Key returns the RFC 5903 section 8.1 key pair for scalar d, after
// checking the RFC's public point is d·G: a mistyped scalar fails here, not
// as a wrong vector.
func rfc5903Key(t *testing.T, d, x, y string) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdh.P256().NewPrivateKey(mustHex(t, d))
	require.NoError(t, err)
	point := append([]byte{0x04}, mustHex(t, x)...)
	point = append(point, mustHex(t, y)...)
	require.Equal(t, point, priv.PublicKey().Bytes(), "the RFC 5903 public point is not d·G")

	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	require.NoError(t, err)
	key, ok := parsed.(*ecdsa.PrivateKey)
	require.True(t, ok)
	require.Zero(t, key.X.Cmp(new(big.Int).SetBytes(mustHex(t, x))))
	return key
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// usbVecRequest encodes a request with the production envelope, at a fixed
// ID so the bytes are reproducible.
func usbVecRequest(t *testing.T, id uint64, name, method string, params interface{}) usbVecMessage {
	t.Helper()
	req := NewRequest(method, params)
	req.ID = id
	b, err := EncodeRequest(req)
	require.NoError(t, err)
	return usbVecMessage{Name: name, Method: method, ID: id, JSON: string(b)}
}

func usbVecResponse(t *testing.T, id uint64, name, method string, result interface{}) usbVecMessage {
	t.Helper()
	b, err := EncodeResponse(id, 0, result)
	require.NoError(t, err)
	return usbVecMessage{Name: name, Method: method, ID: id, JSON: string(b)}
}

// generateUSBVaultVectors builds the whole file from the production
// functions.
func generateUSBVaultVectors(t *testing.T) []byte {
	t.Helper()
	ctx := context.Background()

	initiator := rfc5903Key(t, rfc5903I, rfc5903GIX, rfc5903GIY)
	responder := rfc5903Key(t, rfc5903R, rfc5903GRX, rfc5903GRY)

	initiatorPKIX, err := x509.MarshalPKIXPublicKey(&initiator.PublicKey)
	require.NoError(t, err)
	responderPKIX, err := x509.MarshalPKIXPublicKey(&responder.PublicKey)
	require.NoError(t, err)

	// The RFC's shared secret, through the same ECDH the key factor uses.
	ie, err := initiator.ECDH()
	require.NoError(t, err)
	re, err := responder.ECDH()
	require.NoError(t, err)
	z, err := ie.ECDH(re.PublicKey())
	require.NoError(t, err)
	require.Equal(t, rfc5903GIRX, hex.EncodeToString(z), "RFC 5903 shared secret")

	// The key factor: the responder's key is the factor's key (a PIV slot's
	// public half), and the initiator's key stands for the vault's ephemeral
	// key, so the challenge is the initiator's public key. vaultkey.Open
	// recovers the factor secret exactly as a client does; only its check
	// value is published, never the secret.
	fingerprint, err := vaultkey.Fingerprint(&responder.PublicKey)
	require.NoError(t, err)
	tok, err := vaultkey.NewKeyToken(responder)
	require.NoError(t, err)
	factorSecret, err := vaultkey.Open(ctx, tok, vaultkey.Factor{
		Fingerprint: fingerprint,
		Algorithm:   vaultkey.AlgorithmECDHES,
		Challenge:   initiatorPKIX,
	})
	require.NoError(t, err)
	check := vaultkey.Check(factorSecret)
	clear(factorSecret)

	credentialID := vecRamp(0xc0)[:16]
	prfSalt := vecRamp(0x00)
	prfOutput := fixed(0x5a, 32)

	passphraseFactor := transport.PasswordVaultFactor{
		ID: usbVecFactorPassphrase, Factor: "passphrase", Label: "desk", CreatedAt: usbVecCreatedAt,
	}
	passkeyFactor := transport.PasswordVaultFactor{
		ID: usbVecFactorPasskey, Factor: "passkey", Label: "phone passkey", CreatedAt: usbVecCreatedAt,
		CredentialID: credentialID, PRFSalt: prfSalt, RPID: usbVecRPID,
	}
	keyFactor := transport.PasswordVaultFactor{
		ID: usbVecFactorKey, Factor: "piv", Label: "piv 9d", CreatedAt: usbVecCreatedAt,
		KeyFingerprint: fingerprint, KeyAlgorithm: vaultkey.AlgorithmECDHES,
		KeyChallenge: initiatorPKIX, KeyCheck: check,
		KeyRef: transport.PasswordVaultKeyRef{Backend: "piv", KeyID: "9d"},
	}

	const (
		mStatus = "PasswordVaultStatus"
		mEnroll = "PasswordVaultEnroll"
		mRotate = "PasswordVaultRotate"
		mRemove = "PasswordVaultRemoveFactor"
		mRecov  = "PasswordVaultRecover"
	)

	v := usbVaultVectors{
		Description: "USB vault verbs (SPEC row password-vault-usb, #2730): the JSON-RPC requests, " +
			"responses and vault error responses the desktop and the paired phone exchange inside " +
			"the Noise session; each message's json is the exact plaintext (its UTF-8 bytes). Generated from the production " +
			"functions; asserted byte for byte by xkey-android. Key material: RFC 5903 section 8.1 " +
			"P-256 public keys only; passphrases, recovery codes and PRF output are placeholders.",
		Source: "pkg/pairingproto/usb_vault_vectors_test.go " +
			"(go test ./pkg/pairingproto -run TestUSBVaultVectors -args -update-usb-vault-vectors)",
		RFC5903: usbVecRFC5903{
			Section:        "8.1",
			Curve:          "P-256",
			InitiatorPKIX:  hex.EncodeToString(initiatorPKIX),
			ResponderPKIX:  hex.EncodeToString(responderPKIX),
			SharedSecretX:  hex.EncodeToString(z),
			InitiatorRole:  "the vault's ephemeral key: its public half is the key factor's challenge",
			ResponderRoles: "the key factor's key (a PIV slot's): its public half is enrolled",
		},
		KeyFactor: usbVecKeyFactor{
			Algorithm:   vaultkey.AlgorithmECDHES,
			Fingerprint: fingerprint,
			Challenge:   hex.EncodeToString(initiatorPKIX),
			Check:       hex.EncodeToString(check),
		},
	}

	v.Requests = []usbVecMessage{
		usbVecRequest(t, 1, "status", mStatus, nil),
		usbVecRequest(t, 2, "enroll passphrase", mEnroll, &transport.PasswordVaultEnrollRequest{
			PasswordVaultCredential: transport.PasswordVaultCredential{
				Factor: "passphrase", Passphrase: usbVecPassphrase, Label: "desk",
			},
		}),
		usbVecRequest(t, 3, "enroll passkey", mEnroll, &transport.PasswordVaultEnrollRequest{
			PasswordVaultCredential: transport.PasswordVaultCredential{
				Factor: "passkey", CredentialID: credentialID, PRFSalt: prfSalt, Secret: prfOutput,
				Label: "phone passkey", RPID: usbVecRPID,
			},
		}),
		usbVecRequest(t, 4, "enroll key factor", mEnroll, &transport.PasswordVaultEnrollRequest{
			PasswordVaultCredential: transport.PasswordVaultCredential{
				Factor: "piv", PublicKey: responderPKIX, Label: "piv 9d",
				KeyRef: transport.PasswordVaultKeyRef{Backend: "piv", KeyID: "9d"},
			},
		}),
		usbVecRequest(t, 5, "rotate passphrase", mRotate, &transport.PasswordVaultRotateRequest{
			FactorID: usbVecFactorPassphrase,
			PasswordVaultCredential: transport.PasswordVaultCredential{
				Factor: "passphrase", Passphrase: usbVecNewPassphrase, Label: "desk",
			},
		}),
		usbVecRequest(t, 6, "remove factor", mRemove, &transport.PasswordVaultRemoveFactorRequest{
			FactorID: usbVecFactorPasskey,
		}),
		usbVecRequest(t, 7, "recover", mRecov, &transport.PasswordVaultRecoverRequest{
			RecoveryCode: usbVecRecoveryCode,
			PasswordVaultCredential: transport.PasswordVaultCredential{
				Factor: "passphrase", Passphrase: usbVecNewPassphrase, Label: "desk",
			},
		}),
	}

	v.Responses = []usbVecMessage{
		usbVecResponse(t, 1, "status", mStatus, &transport.PasswordVaultStatusResponse{
			Initialized: true,
			Factors:     []transport.PasswordVaultFactor{passphraseFactor, passkeyFactor, keyFactor},
			PasskeyRPID: usbVecRPID,
		}),
		usbVecResponse(t, 2, "enroll passphrase (first factor: recovery code issued)", mEnroll,
			&transport.PasswordVaultEnrollResponse{Factor: passphraseFactor, RecoveryCode: usbVecRecoveryCode}),
		usbVecResponse(t, 3, "enroll passkey", mEnroll, &transport.PasswordVaultEnrollResponse{Factor: passkeyFactor}),
		usbVecResponse(t, 4, "enroll key factor", mEnroll, &transport.PasswordVaultEnrollResponse{Factor: keyFactor}),
		usbVecResponse(t, 5, "rotate passphrase", mRotate, &transport.PasswordVaultEnrollResponse{Factor: passphraseFactor}),
		usbVecResponse(t, 6, "remove factor", mRemove, struct{}{}),
		usbVecResponse(t, 7, "recover (a new recovery code issued)", mRecov,
			&transport.PasswordVaultEnrollResponse{Factor: passphraseFactor, RecoveryCode: usbVecNewRecoveryCode}),
	}

	// The phone embeds the staticpw vault: each of its refusals goes on the
	// wire with the code VaultErrorCode gives it.
	refusals := []struct {
		name string
		err  error
	}{
		{"not initialized", staticpw.ErrVaultNotInitialized},
		{"credential rejected", staticpw.ErrVaultCredentialRejected},
		{"invalid credential", staticpw.ErrVaultInvalidCredential},
		{"factor not found", staticpw.ErrVaultFactorNotFound},
		{"last factor", staticpw.ErrVaultLastFactor},
		{"recovery factor", staticpw.ErrVaultRecoveryFactor},
		{"passkey exists", staticpw.ErrVaultPasskeyExists},
		{"key exists", staticpw.ErrVaultKeyExists},
		{"relying party mismatch", staticpw.ErrVaultRelyingPartyMismatch},
		{"passkey unavailable", staticpw.ErrVaultPasskeyUnavailable},
		{"store locked", staticpw.ErrStoreLocked},
	}
	for i, r := range refusals {
		code, ok := VaultErrorCode(r.err)
		require.True(t, ok, "%s has no wire code", r.name)
		id := uint64(100 + i)
		b, err := EncodeErrorResponse(id, 0, code, r.err.Error(), nil)
		require.NoError(t, err)
		v.Errors = append(v.Errors, usbVecError{
			Name: r.name, Code: code, Message: r.err.Error(), ID: id, JSON: string(b),
		})
	}

	out, err := json.MarshalIndent(v, "", "  ")
	require.NoError(t, err)
	return append(out, '\n')
}

// TestUSBVaultVectorsMatchTheCommittedFile regenerates the vectors and fails
// when the committed file differs.
func TestUSBVaultVectorsMatchTheCommittedFile(t *testing.T) {
	generated := generateUSBVaultVectors(t)

	if *updateUSBVaultVectors {
		require.NoError(t, os.MkdirAll(filepath.Dir(usbVaultVectorsPath), 0o755))
		require.NoError(t, os.WriteFile(usbVaultVectorsPath, generated, 0o644))
	}

	committed, err := os.ReadFile(usbVaultVectorsPath)
	require.NoError(t, err, "the committed vector file is missing")
	if !bytes.Equal(committed, generated) {
		t.Fatalf("%s differs from what the production functions produce: a USB vault wire change. "+
			"Regenerate only on purpose (-update-usb-vault-vectors) and move xkey-android with it.",
			usbVaultVectorsPath)
	}

	// Generation is deterministic: a second run gives the same bytes.
	assert.Equal(t, generated, generateUSBVaultVectors(t))
}

// TestUSBVaultVectorsDecode reads the committed file back through the
// production decoders: every request decodes to its method, every response
// to the transport type, and every error response maps to the sentinel the
// desktop matches.
func TestUSBVaultVectorsDecode(t *testing.T) {
	raw, err := os.ReadFile(usbVaultVectorsPath)
	require.NoError(t, err)
	var v usbVaultVectors
	require.NoError(t, json.Unmarshal(raw, &v))

	methods := map[string]bool{}
	for _, r := range v.Requests {
		req, err := DecodeRequest([]byte(r.JSON))
		require.NoError(t, err, r.Name)
		assert.Equal(t, r.Method, req.Method, r.Name)
		assert.Equal(t, r.ID, req.ID, r.Name)
		assert.Equal(t, JSONRPCVersion, req.JSONRPC, r.Name)
		methods[r.Method] = true
	}
	assert.Equal(t, map[string]bool{
		"PasswordVaultStatus": true, "PasswordVaultEnroll": true, "PasswordVaultRotate": true,
		"PasswordVaultRemoveFactor": true, "PasswordVaultRecover": true,
	}, methods, "the vectors cover exactly the five SPEC methods")

	for _, r := range v.Responses {
		resp, err := DecodeResponse([]byte(r.JSON))
		require.NoError(t, err, r.Name)
		require.Nil(t, resp.Error, r.Name)
		assert.Equal(t, r.ID, resp.ID, r.Name)
		if r.Method == "PasswordVaultStatus" {
			var status transport.PasswordVaultStatusResponse
			require.NoError(t, json.Unmarshal(resp.Result, &status))
			require.Len(t, status.Factors, 3)
			kf := status.Factors[2]
			assert.Equal(t, v.KeyFactor.Fingerprint, kf.KeyFingerprint)
			assert.Equal(t, v.KeyFactor.Challenge, hex.EncodeToString(kf.KeyChallenge))
			assert.Equal(t, v.KeyFactor.Check, hex.EncodeToString(kf.KeyCheck))
		}
	}

	// A recovery answers with a code that replaces the one it spends.
	var spent transport.PasswordVaultRecoverRequest
	var recovered transport.PasswordVaultEnrollResponse
	for _, r := range v.Requests {
		if r.Method == "PasswordVaultRecover" {
			require.NoError(t, json.Unmarshal([]byte(r.JSON), &struct{ Params any }{&spent}))
		}
	}
	for _, r := range v.Responses {
		if r.Method == "PasswordVaultRecover" {
			require.NoError(t, json.Unmarshal([]byte(r.JSON), &struct{ Result any }{&recovered}))
		}
	}
	for _, code := range []string{spent.RecoveryCode, recovered.RecoveryCode} {
		_, asIssued := staticpw.ParseRecoveryCode(code)
		assert.True(t, asIssued, "%q is not in the vault's format", code)
	}
	assert.NotEqual(t, spent.RecoveryCode, recovered.RecoveryCode)

	require.Len(t, v.Errors, len(vaultErrorCodeTable), "one error vector per vault code")
	for _, e := range v.Errors {
		resp, err := DecodeResponse([]byte(e.JSON))
		require.NoError(t, err, e.Name)
		require.NotNil(t, resp.Error, e.Name)
		assert.Equal(t, e.Code, resp.Error.Code, e.Name)
		mapped := MapRPCError(resp.Error)
		found := false
		for _, tc := range vaultErrorCodeTable {
			if tc.code == e.Code {
				assert.True(t, errors.Is(mapped, tc.sentinel), "%s maps to %v", e.Name, mapped)
				found = true
			}
		}
		assert.True(t, found, "%s: code %d is not a vault code", e.Name, e.Code)
	}
}

// TestUSBVaultKeyFactorVectorOpensWithTheResponderKey proves the published
// key factor is the one the RFC 5903 responder key opens, and that another
// key is refused: a client following the vectors recovers a secret whose
// check matches, and a wrong token gets ErrWrongKey.
func TestUSBVaultKeyFactorVectorOpensWithTheResponderKey(t *testing.T) {
	raw, err := os.ReadFile(usbVaultVectorsPath)
	require.NoError(t, err)
	var v usbVaultVectors
	require.NoError(t, json.Unmarshal(raw, &v))

	f := vaultkey.Factor{
		Fingerprint: v.KeyFactor.Fingerprint,
		Algorithm:   v.KeyFactor.Algorithm,
		Challenge:   mustHex(t, v.KeyFactor.Challenge),
		Check:       mustHex(t, v.KeyFactor.Check),
	}
	responder := rfc5903Key(t, rfc5903R, rfc5903GRX, rfc5903GRY)
	tok, err := vaultkey.NewKeyToken(responder)
	require.NoError(t, err)
	secret, err := vaultkey.Open(context.Background(), tok, f)
	require.NoError(t, err)
	assert.Len(t, secret, vaultkey.SecretLength)
	clear(secret)

	initiator := rfc5903Key(t, rfc5903I, rfc5903GIX, rfc5903GIY)
	wrong, err := vaultkey.NewKeyToken(initiator)
	require.NoError(t, err)
	_, err = vaultkey.Open(context.Background(), wrong, f)
	assert.ErrorIs(t, err, vaultkey.ErrWrongKey)
}

// TestUSBVaultVectorsHoldNoSecret guards the file's promise: no private
// scalar of the RFC keys, no PEM block, and only the placeholder credentials.
func TestUSBVaultVectorsHoldNoSecret(t *testing.T) {
	raw, err := os.ReadFile(usbVaultVectorsPath)
	require.NoError(t, err)
	text := strings.ToLower(string(raw))
	for _, scalar := range []string{rfc5903I, rfc5903R} {
		assert.NotContains(t, text, scalar, "a private scalar is in the vector file")
	}
	assert.NotContains(t, text, "private key")
	assert.NotContains(t, text, "-----begin")
}
