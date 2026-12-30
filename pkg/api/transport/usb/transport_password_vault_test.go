// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package usb

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// vaultVectorsPath is the interop file the phone's tests hold a copy of.
const vaultVectorsPath = "../../../pairingproto/testdata/usb_vault_vectors.json"

// The placeholders of the vectors file, and the factor IDs it uses.
const (
	vecPassphrase       = "example-passphrase-not-a-secret"
	vecNewPassphrase    = "example-passphrase-rotated"
	vecRecoveryCode     = "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"
	vecRPID             = "example.com"
	vecCreatedAt        = "2026-01-01T00:00:00Z"
	vecFactorPassphrase = "00000000-0000-4000-8000-000000000001"
	vecFactorPasskey    = "00000000-0000-4000-8000-000000000002"
	vecFactorKey        = "00000000-0000-4000-8000-000000000003"
)

// vaultVectors is the part of the vectors file these tests read.
type vaultVectors struct {
	RFC5903 struct {
		ResponderPublic string `json:"responder_public_pkix"`
	} `json:"rfc5903"`
	KeyFactor struct {
		Algorithm   string `json:"algorithm"`
		Fingerprint string `json:"fingerprint"`
		Challenge   string `json:"challenge_pkix"`
		Check       string `json:"check"`
	} `json:"key_factor"`
	Requests  []vaultVector `json:"requests"`
	Responses []vaultVector `json:"responses"`
	Errors    []vaultVector `json:"errors"`
}

// vaultVector is one message: JSON is its exact plaintext. Method is empty
// on an error response; Code and Message are set only there.
type vaultVector struct {
	Name    string `json:"name"`
	Method  string `json:"method"`
	ID      uint64 `json:"id"`
	Code    int    `json:"code"`
	Message string `json:"message"`
	JSON    string `json:"json"`
}

func loadVaultVectors(t *testing.T) *vaultVectors {
	t.Helper()
	raw, err := os.ReadFile(vaultVectorsPath)
	require.NoError(t, err)
	var v vaultVectors
	require.NoError(t, json.Unmarshal(raw, &v))
	return &v
}

// byID returns the vector with the ID a request and its response share.
func byID(t *testing.T, vectors []vaultVector, id uint64) vaultVector {
	t.Helper()
	for _, v := range vectors {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("no vector with id %d", id)
	return vaultVector{}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	require.NotEmpty(t, b)
	return b
}

// byteRange returns n bytes counting up from first.
func byteRange(first byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = first + byte(i)
	}
	return b
}

// vectorPhone is a paired fakePhone that records the plaintext of the
// request it receives and answers with exact plaintext bytes, so a test
// compares what crosses the Noise session and not a re-encoding of it.
type vectorPhone struct {
	*fakePhone
	answer string
	sent   []byte
}

func (p *vectorPhone) SendAndReceive(_ context.Context, message []byte) ([]byte, error) {
	plaintext, err := p.session.Decrypt(message)
	if err != nil {
		return nil, err
	}
	p.sent = plaintext
	return p.session.Encrypt([]byte(p.answer))
}

// newVectorTransport returns a connected transport whose phone answers every
// request with answer. The bool is false when newPairedTransport's is.
func newVectorTransport(t *testing.T, answer string) (*Transport, *vectorPhone, bool) {
	t.Helper()
	fake := &fakePhone{}
	tr, ok := newPairedTransport(t, fake)
	if !ok {
		return nil, nil, false
	}
	phone := &vectorPhone{fakePhone: fake, answer: answer}
	tr.phoneUSB = phone
	return tr, phone, true
}

// vaultVerb is one call of a vault verb: the vector it corresponds to, the
// result the vector's response must decode to (nil for remove factor, which
// has none) and the secrets its request carries.
type vaultVerb struct {
	name    string
	method  string
	id      uint64
	want    any
	secrets []string
	// call returns the result as nil when the method returned a nil
	// pointer, and for remove factor always.
	call func(ctx context.Context, tr *Transport) (any, error)
}

// result turns a method's answer into an untyped one, so that a nil pointer
// compares equal to nil.
func result[T any](resp *T, err error) (any, error) {
	if resp == nil {
		return nil, err
	}
	return resp, err
}

// vaultVerbs lists a call for each request vector. The request values are
// written out here, not read back from the request vectors, so a field the
// transport types lose or rename makes the comparison fail.
func vaultVerbs(t *testing.T, v *vaultVectors) []vaultVerb {
	t.Helper()

	credentialID := byteRange(0xc0, 16)
	prfSalt := byteRange(0, 32)
	prfOutput := bytes.Repeat([]byte{0x5a}, 32)
	keyRef := transport.PasswordVaultKeyRef{Backend: "piv", KeyID: "9d"}

	passphraseFactor := transport.PasswordVaultFactor{
		ID: vecFactorPassphrase, Factor: "passphrase", Label: "desk", CreatedAt: vecCreatedAt,
	}
	passkeyFactor := transport.PasswordVaultFactor{
		ID: vecFactorPasskey, Factor: "passkey", Label: "phone passkey", CreatedAt: vecCreatedAt,
		CredentialID: credentialID, PRFSalt: prfSalt, RPID: vecRPID,
	}
	keyFactor := transport.PasswordVaultFactor{
		ID: vecFactorKey, Factor: "piv", Label: "piv 9d", CreatedAt: vecCreatedAt,
		KeyFingerprint: v.KeyFactor.Fingerprint,
		KeyAlgorithm:   v.KeyFactor.Algorithm,
		KeyChallenge:   unhex(t, v.KeyFactor.Challenge),
		KeyCheck:       unhex(t, v.KeyFactor.Check),
		KeyRef:         keyRef,
	}

	enroll := func(cred transport.PasswordVaultCredential) func(context.Context, *Transport) (any, error) {
		return func(ctx context.Context, tr *Transport) (any, error) {
			return result(tr.PasswordVaultEnroll(ctx, &transport.PasswordVaultEnrollRequest{PasswordVaultCredential: cred}))
		}
	}
	rotated := transport.PasswordVaultCredential{Factor: "passphrase", Passphrase: vecNewPassphrase, Label: "desk"}

	return []vaultVerb{
		{
			name: "status", method: "PasswordVaultStatus", id: 1,
			want: &transport.PasswordVaultStatusResponse{
				Initialized: true,
				Factors:     []transport.PasswordVaultFactor{passphraseFactor, passkeyFactor, keyFactor},
				PasskeyRPID: vecRPID,
			},
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return result(tr.PasswordVaultStatus(ctx))
			},
		},
		{
			name: "enroll passphrase", method: "PasswordVaultEnroll", id: 2,
			want:    &transport.PasswordVaultEnrollResponse{Factor: passphraseFactor, RecoveryCode: vecRecoveryCode},
			secrets: []string{vecPassphrase},
			call:    enroll(transport.PasswordVaultCredential{Factor: "passphrase", Passphrase: vecPassphrase, Label: "desk"}),
		},
		{
			name: "enroll passkey", method: "PasswordVaultEnroll", id: 3,
			want: &transport.PasswordVaultEnrollResponse{Factor: passkeyFactor},
			// 0x5a is 'Z', and base64 of a run of it repeats "Wlpa".
			secrets: []string{string(prfOutput[:8]), "WlpaWlpa", hex.EncodeToString(prfOutput[:8]), "90 90 90"},
			call: enroll(transport.PasswordVaultCredential{
				Factor: "passkey", CredentialID: credentialID, PRFSalt: prfSalt,
				Secret: prfOutput, Label: "phone passkey", RPID: vecRPID,
			}),
		},
		{
			name: "enroll key factor", method: "PasswordVaultEnroll", id: 4,
			want: &transport.PasswordVaultEnrollResponse{Factor: keyFactor},
			call: enroll(transport.PasswordVaultCredential{
				Factor: "piv", Label: "piv 9d", KeyRef: keyRef,
				PublicKey: unhex(t, v.RFC5903.ResponderPublic),
			}),
		},
		{
			name: "rotate passphrase", method: "PasswordVaultRotate", id: 5,
			want:    &transport.PasswordVaultEnrollResponse{Factor: passphraseFactor},
			secrets: []string{vecNewPassphrase},
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return result(tr.PasswordVaultRotate(ctx, &transport.PasswordVaultRotateRequest{
					FactorID: vecFactorPassphrase, PasswordVaultCredential: rotated,
				}))
			},
		},
		{
			name: "remove factor", method: "PasswordVaultRemoveFactor", id: 6,
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return nil, tr.PasswordVaultRemoveFactor(ctx, &transport.PasswordVaultRemoveFactorRequest{FactorID: vecFactorPasskey})
			},
		},
		{
			name: "recover", method: "PasswordVaultRecover", id: 7,
			want:    &transport.PasswordVaultEnrollResponse{Factor: passphraseFactor, RecoveryCode: vecRecoveryCode},
			secrets: []string{vecRecoveryCode, vecNewPassphrase},
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return result(tr.PasswordVaultRecover(ctx, &transport.PasswordVaultRecoverRequest{
					RecoveryCode: vecRecoveryCode, PasswordVaultCredential: rotated,
				}))
			},
		},
	}
}

// TestPasswordVaultVerbsMatchTheSharedVectors proves each verb sends the
// vector's request and decodes the vector's response. The whole decoded
// request is compared, so a params member on status fails it too; only the
// request ID, which the transport counts up, is taken from the vector.
func TestPasswordVaultVerbsMatchTheSharedVectors(t *testing.T) {
	v := loadVaultVectors(t)
	verbs := vaultVerbs(t, v)
	require.Len(t, verbs, len(v.Requests), "one call per request vector")
	require.Len(t, v.Responses, len(v.Requests), "one response vector per request vector")

	for _, verb := range verbs {
		t.Run(verb.name, func(t *testing.T) {
			request := byID(t, v.Requests, verb.id)
			response := byID(t, v.Responses, verb.id)
			require.Equal(t, verb.method, request.Method)
			require.Equal(t, verb.method, response.Method)

			tr, phone, ok := newVectorTransport(t, response.JSON)
			if !ok {
				return
			}
			got, err := verb.call(context.Background(), tr)
			require.NoError(t, err)
			assert.Equal(t, verb.want, got)

			var sent, want map[string]any
			require.NoError(t, json.Unmarshal(phone.sent, &sent))
			require.NoError(t, json.Unmarshal([]byte(request.JSON), &want))
			assert.NotZero(t, sent["id"])
			sent["id"] = want["id"]
			assert.Equal(t, want, sent)
			assert.Equal(t, verb.method, sent["method"])
		})
	}
}

// TestPasswordVaultVerbsReturnTheVectorsVaultErrors runs every vault error
// response of the vectors through every verb.
func TestPasswordVaultVerbsReturnTheVectorsVaultErrors(t *testing.T) {
	typed := map[int]struct{ vault, proto error }{
		-32044: {staticpw.ErrVaultNotInitialized, pairingproto.ErrVaultNotInitialized},
		-32045: {staticpw.ErrVaultCredentialRejected, pairingproto.ErrVaultCredentialRejected},
		-32046: {staticpw.ErrVaultInvalidCredential, pairingproto.ErrVaultInvalidCredential},
		-32047: {staticpw.ErrVaultFactorNotFound, pairingproto.ErrVaultFactorNotFound},
		-32048: {staticpw.ErrVaultLastFactor, pairingproto.ErrVaultLastFactor},
		-32049: {staticpw.ErrVaultRecoveryFactor, pairingproto.ErrVaultRecoveryFactor},
		-32050: {staticpw.ErrVaultPasskeyExists, pairingproto.ErrVaultPasskeyExists},
		-32051: {staticpw.ErrVaultKeyExists, pairingproto.ErrVaultKeyExists},
		-32052: {staticpw.ErrVaultRelyingPartyMismatch, pairingproto.ErrVaultRelyingPartyMismatch},
		-32053: {staticpw.ErrVaultPasskeyUnavailable, pairingproto.ErrVaultPasskeyUnavailable},
		-32054: {staticpw.ErrStoreLocked, pairingproto.ErrVaultLocked},
	}
	v := loadVaultVectors(t)
	require.Len(t, v.Errors, len(typed), "one error vector per vault code")

	for _, verb := range vaultVerbs(t, v) {
		tr, phone, ok := newVectorTransport(t, "")
		if !ok {
			return
		}
		for _, vector := range v.Errors {
			t.Run(verb.name+"/"+vector.Name, func(t *testing.T) {
				want, known := typed[vector.Code]
				require.True(t, known, "code %d", vector.Code)

				phone.answer = vector.JSON
				got, err := verb.call(context.Background(), tr)
				require.Error(t, err)
				assert.Nil(t, got, "a result came with the error")

				assert.ErrorIs(t, err, want.vault)
				assert.ErrorIs(t, err, want.proto)
				assert.ErrorIs(t, err, ErrRequestFailed)
				var vaultErr *VaultError
				require.ErrorAs(t, err, &vaultErr)
				assert.Equal(t, vector.Code, vaultErr.Code)
				assert.Equal(t, vector.Message, vaultErr.Message)
			})
		}
	}
}

// TestPasswordVaultVerbsNotConnected proves each verb refuses with the very
// error PasswordStoreUnlock refuses with.
func TestPasswordVaultVerbsNotConnected(t *testing.T) {
	for _, verb := range vaultVerbs(t, loadVaultVectors(t)) {
		t.Run(verb.name, func(t *testing.T) {
			tr, err := New()
			require.NoError(t, err)
			unlockErr := tr.PasswordStoreUnlock(context.Background(), &transport.PasswordStoreUnlockRequest{})
			require.ErrorIs(t, unlockErr, ErrNotConnected)

			got, err := verb.call(context.Background(), tr)
			assert.Equal(t, unlockErr, err)
			assert.Nil(t, got)
		})
	}
}

// TestPasswordVaultVerbsFailWithoutResultOrSecret takes each verb through
// every way a call fails, among them a phone that does not serve the verb
// yet: no result comes with the error, and neither the error text nor the
// transport's log, at its most verbose, holds a secret of the exchange.
func TestPasswordVaultVerbsFailWithoutResultOrSecret(t *testing.T) {
	v := loadVaultVectors(t)
	cases := []struct {
		name string
		// answer is the phone's plaintext; sendErr fails the bus instead.
		answer  string
		sendErr error
		want    error
		// hasResult marks a failure to decode the result, which remove
		// factor does not read.
		hasResult bool
	}{
		{name: "vault refusal", answer: v.Errors[1].JSON, want: staticpw.ErrVaultCredentialRejected},
		{name: "method not served", answer: `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`, want: ErrRequestFailed},
		{name: "not JSON", answer: vecRecoveryCode, want: transport.ErrInvalidResponse},
		{name: "bus failure", sendErr: errors.New("bus gone"), want: transport.ErrConnectionFailed},
		{
			name:      "result of the wrong type",
			answer:    `{"jsonrpc":"2.0","id":1,"result":{"recovery_code":"` + vecRecoveryCode + `","factor":"` + vecRecoveryCode + `","factors":"` + vecRecoveryCode + `"}}`,
			want:      transport.ErrInvalidResponse,
			hasResult: true,
		},
	}

	for _, verb := range vaultVerbs(t, v) {
		for _, tc := range cases {
			if tc.hasResult && verb.want == nil {
				continue
			}
			t.Run(verb.name+"/"+tc.name, func(t *testing.T) {
				tr, phone, ok := newVectorTransport(t, tc.answer)
				if !ok {
					return
				}
				if tc.sendErr != nil {
					// The plain fake returns its send error before it
					// answers.
					phone.sendErr = tc.sendErr
					tr.phoneUSB = phone.fakePhone
				}
				var logged bytes.Buffer
				tr.log = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))

				got, err := verb.call(context.Background(), tr)
				require.ErrorIs(t, err, tc.want)
				assert.Nil(t, got, "a result came with the error")

				for _, secret := range append([]string{vecRecoveryCode}, verb.secrets...) {
					assert.NotContains(t, err.Error(), secret)
					assert.NotContains(t, logged.String(), secret)
				}
			})
		}
	}
}
