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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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
	vecNewRecoveryCode  = "BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB"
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
// compares what crosses the Noise session and not a re-encoding of it. Only
// the answer's envelope ID is not taken as it is: it becomes the request's,
// plus idOffset.
type vectorPhone struct {
	*fakePhone
	answer   string
	idOffset uint64
	sent     []byte
}

// envelopeID matches the envelope's ID, a number, however its member is
// spelled; a factor's is a string.
var envelopeID = regexp.MustCompile(`(?i)("id"):[0-9]+`)

func (p *vectorPhone) Send(_ context.Context, message []byte) error {
	plaintext, err := p.session.Decrypt(message)
	if err != nil {
		return err
	}
	p.sent = plaintext
	req, err := pairingproto.DecodeRequest(plaintext)
	if err != nil {
		return err
	}
	id := `${1}:` + strconv.FormatUint(req.ID+p.idOffset, 10)
	reply, err := p.session.Encrypt([]byte(envelopeID.ReplaceAllString(p.answer, id)))
	if err != nil {
		return err
	}
	p.outbox = append(p.outbox, reply)
	return nil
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
			want:    &transport.PasswordVaultEnrollResponse{Factor: passphraseFactor, RecoveryCode: vecNewRecoveryCode},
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

// TestPasswordVaultVerbsRequireACompleteSuccess answers each verb with
// envelopes that carry neither an error nor the result the verb has.
func TestPasswordVaultVerbsRequireACompleteSuccess(t *testing.T) {
	const (
		factor   = `"factor":{"id":"` + vecFactorPassphrase + `","factor":"passphrase","created_at":"` + vecCreatedAt + `"}`
		code     = `"recovery_code":"` + vecRecoveryCode + `"`
		envelope = `{"jsonrpc":"2.0","id":1`
	)
	enrolls := []string{"PasswordVaultEnroll", "PasswordVaultRotate", "PasswordVaultRecover"}
	all := append([]string{"PasswordVaultStatus", "PasswordVaultRemoveFactor"}, enrolls...)
	cases := []struct {
		name    string
		answer  string
		methods []string
	}{
		{"no result and no error", envelope + `}`, all},
		{"null result", envelope + `,"result":null}`, all},
		{"null result and null error", envelope + `,"result":null,"error":null}`, all},
		{"result true", envelope + `,"result":true}`, all},
		{"result is an array", envelope + `,"result":[]}`, all},
		{"empty result", envelope + `,"result":{}}`, enrolls},
		{"code without factor", envelope + `,"result":{` + code + `}}`, enrolls},
		{"null factor", envelope + `,"result":{"factor":null,` + code + `}}`, enrolls},
		{"factor without id", envelope + `,"result":{"factor":{"factor":"passphrase"},` + code + `}}`, enrolls},
		{"factor without type", envelope + `,"result":{"factor":{"id":"` + vecFactorPassphrase + `"},` + code + `}}`, enrolls},
		{"factor without code", envelope + `,"result":{` + factor + `}}`, []string{"PasswordVaultRecover"}},
		{"factor with empty code", envelope + `,"result":{` + factor + `,"recovery_code":""}}`, []string{"PasswordVaultRecover"}},
	}

	for _, verb := range vaultVerbs(t, loadVaultVectors(t)) {
		for _, tc := range cases {
			if !slices.Contains(tc.methods, verb.method) {
				continue
			}
			t.Run(verb.name+"/"+tc.name, func(t *testing.T) {
				tr, _, ok := newVectorTransport(t, tc.answer)
				if !ok {
					return
				}
				got, err := verb.call(context.Background(), tr)
				require.ErrorIs(t, err, transport.ErrInvalidResponse)
				assert.NotErrorIs(t, err, ErrRequestFailed)
				assert.Nil(t, got, "a result came with the error")
				assert.NotContains(t, err.Error(), vecRecoveryCode)
			})
		}
	}
}

// TestPasswordVaultVerbsCheckTheRecoveryCode answers with a complete success
// whose recovery code the vault's user could not use, or could.
func TestPasswordVaultVerbsCheckTheRecoveryCode(t *testing.T) {
	recovers := func(spent string) func(*Transport) (*transport.PasswordVaultEnrollResponse, error) {
		return func(tr *Transport) (*transport.PasswordVaultEnrollResponse, error) {
			return tr.PasswordVaultRecover(context.Background(), &transport.PasswordVaultRecoverRequest{RecoveryCode: spent})
		}
	}
	enroll := func(tr *Transport) (*transport.PasswordVaultEnrollResponse, error) {
		return tr.PasswordVaultEnroll(context.Background(), &transport.PasswordVaultEnrollRequest{})
	}
	typed := strings.ToLower(strings.ReplaceAll(vecRecoveryCode, "-", " "))

	type codeCase struct {
		name, code string
		call       func(*Transport) (*transport.PasswordVaultEnrollResponse, error)
		// refused is empty for a code the caller gets.
		refused string
	}
	const badFormat, isSpent = "not in the vault's format", "is the spent one"
	cases := []codeCase{
		{"recover/new code", vecNewRecoveryCode, recovers(vecRecoveryCode), ""},
		{"recover/new code for a typed one", vecNewRecoveryCode, recovers(typed), ""},
		{"recover/spent code", vecRecoveryCode, recovers(vecRecoveryCode), isSpent},
		{"recover/spent code as typed", vecRecoveryCode, recovers(typed), isSpent},
		{"enroll/first code", vecNewRecoveryCode, enroll, ""},
	}
	for name, code := range map[string]string{
		"a group short": vecNewRecoveryCode[5:],
		"a group long":  vecNewRecoveryCode + "-BBBB",
		"lower case":    strings.ToLower(vecNewRecoveryCode),
		"no groups":     strings.ReplaceAll(vecNewRecoveryCode, "-", ""),
		"not base32":    "0189" + vecNewRecoveryCode[4:],
		"dashes only":   "----",
	} {
		cases = append(cases,
			codeCase{"recover/" + name, code, recovers(vecRecoveryCode), badFormat},
			codeCase{"enroll/" + name, code, enroll, badFormat})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr, _, ok := newVectorTransport(t, `{"jsonrpc":"2.0","id":1,"result":{"factor":{"id":"`+vecFactorPassphrase+`","factor":"passphrase"},"recovery_code":"`+tc.code+`"}}`)
			if !ok {
				return
			}
			got, err := tc.call(tr)
			if tc.refused == "" {
				require.NoError(t, err)
				assert.Equal(t, tc.code, got.RecoveryCode)
				return
			}
			require.ErrorIs(t, err, transport.ErrInvalidResponse)
			assert.ErrorContains(t, err, tc.refused)
			assert.Nil(t, got, "a result came with the error")
			for _, secret := range []string{tc.code, vecRecoveryCode, typed} {
				assert.NotContains(t, err.Error(), secret)
			}
		})
	}
}

// TestPasswordVaultEnrollTellsAnOmittedCodeFromABadOne checks that an
// enrollment may omit the recovery code, but not send one that holds none.
func TestPasswordVaultEnrollTellsAnOmittedCodeFromABadOne(t *testing.T) {
	for name, tc := range map[string]struct {
		member  string
		refused bool
	}{
		"omitted":     {"", false},
		"empty":       {`,"recovery_code":""`, true},
		"null":        {`,"recovery_code":null`, true},
		"blank":       {`,"recovery_code":" "`, true},
		"number":      {`,"recovery_code":0`, true},
		"object":      {`,"recovery_code":{}`, true},
		"nulled last": {`,"recovery_code":"` + vecNewRecoveryCode + `","recovery_code":null`, true},
	} {
		t.Run(name, func(t *testing.T) {
			tr, _, ok := newVectorTransport(t, `{"jsonrpc":"2.0","id":1,"result":{"factor":{"id":"`+vecFactorPassphrase+`","factor":"passphrase"}`+tc.member+`}}`)
			if !ok {
				return
			}
			got, err := tr.PasswordVaultEnroll(context.Background(), &transport.PasswordVaultEnrollRequest{})
			if tc.refused {
				require.ErrorIs(t, err, transport.ErrInvalidResponse)
				assert.Nil(t, got, "a result came with the error")
				assert.NotContains(t, err.Error(), vecNewRecoveryCode)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, vecFactorPassphrase, got.Factor.ID)
			assert.Empty(t, got.RecoveryCode)
		})
	}
}

// TestPasswordVaultVerbsRefuseARepeatedRecoveryCode answers with a complete
// success that names the recovery code twice: a well-formed one must not hide
// one that holds none, whichever comes first and however the name is spelled.
func TestPasswordVaultVerbsRefuseARepeatedRecoveryCode(t *testing.T) {
	const number = "8675309"
	good := `"` + vecNewRecoveryCode + `"`
	verbs := map[string]func(tr *Transport) (*transport.PasswordVaultEnrollResponse, error){
		"enroll": func(tr *Transport) (*transport.PasswordVaultEnrollResponse, error) {
			return tr.PasswordVaultEnroll(context.Background(), &transport.PasswordVaultEnrollRequest{})
		},
		"rotate": func(tr *Transport) (*transport.PasswordVaultEnrollResponse, error) {
			return tr.PasswordVaultRotate(context.Background(), &transport.PasswordVaultRotateRequest{})
		},
		"recover": func(tr *Transport) (*transport.PasswordVaultEnrollResponse, error) {
			return tr.PasswordVaultRecover(context.Background(), &transport.PasswordVaultRecoverRequest{RecoveryCode: vecRecoveryCode})
		},
	}
	pairs := map[string][2]string{
		"empty first":  {`""`, good},
		"empty last":   {good, `""`},
		"null first":   {`null`, good},
		"null last":    {good, `null`},
		"number first": {number, good},
		"number last":  {good, number},
		"both good":    {good, good},
	}
	spellings := map[string][2]string{
		"same name":         {"recovery_code", "recovery_code"},
		"first other case":  {"Recovery_Code", "recovery_code"},
		"second other case": {"recovery_code", "RECOVERY_CODE"},
	}
	for verb, call := range verbs {
		for pair, values := range pairs {
			for spelling, names := range spellings {
				t.Run(verb+"/"+pair+"/"+spelling, func(t *testing.T) {
					tr, _, ok := newVectorTransport(t, `{"jsonrpc":"2.0","id":1,"result":{"`+names[0]+`":`+values[0]+
						`,"factor":{"id":"`+vecFactorPassphrase+`","factor":"passphrase"},"`+names[1]+`":`+values[1]+`}}`)
					if !ok {
						return
					}
					got, err := call(tr)
					require.ErrorIs(t, err, transport.ErrInvalidResponse)
					assert.Nil(t, got, "a result came with the error")
					assert.ErrorContains(t, err, "names the recovery code twice")
					assert.NotContains(t, err.Error(), vecNewRecoveryCode)
					assert.NotContains(t, err.Error(), number)
				})
			}
		}
	}
}

// TestRequestRefusesAReplyWithAnotherID answers with the ID of another
// request, or with none that can be read: neither the result nor the error of that reply reaches the caller,
// and the transport, out of step with the phone, is disconnected.
func TestRequestRefusesAReplyWithAnotherID(t *testing.T) {
	v := loadVaultVectors(t)
	answers := map[string]string{
		"result":                           byID(t, v.Responses, 7).JSON,
		"error":                            v.Errors[1].JSON,
		"error with an object as its data": `{"jsonrpc":"2.0","id":1,"error":{"code":-32045,"message":"refused","data":{"tries":2}}}`,
		"error without an ID":              `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`,
		"ID of another type":               `{"jsonrpc":"2.0","id":"1","result":{}}`,
		"not JSON":                         `result`,
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			tr, phone, ok := newVectorTransport(t, answer)
			if !ok {
				return
			}
			phone.idOffset = 1

			var resp transport.PasswordVaultEnrollResponse
			err := tr.Request(context.Background(), methodPasswordVaultRecover, nil, &resp)
			require.ErrorIs(t, err, transport.ErrInvalidResponse)
			assert.NotErrorIs(t, err, ErrRequestFailed)
			assert.Zero(t, resp)

			assert.False(t, tr.Healthy(context.Background()))
			err = tr.Request(context.Background(), methodPasswordVaultStatus, nil, nil)
			assert.ErrorIs(t, err, ErrNotConnected)
		})
	}
}

// TestRequestRefusesAReplyWithoutOneExactID answers with the request's own
// ID, but in a member that is repeated or not spelled "id": such a reply is
// refused like one with another ID.
func TestRequestRefusesAReplyWithoutOneExactID(t *testing.T) {
	answers := map[string]string{
		"other spelling after":  `{"jsonrpc":"2.0","id":1,"ID":1,"result":{}}`,
		"other spelling before": `{"jsonrpc":"2.0","Id":1,"id":1,"result":{}}`,
		"other spelling alone":  `{"jsonrpc":"2.0","ID":1,"result":{}}`,
		"named twice":           `{"jsonrpc":"2.0","id":1,"id":1,"result":{}}`,
		"error named twice":     `{"jsonrpc":"2.0","id":1,"error":{"code":-32045,"message":"refused"},"id":1}`,
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			tr, _, ok := newVectorTransport(t, answer)
			if !ok {
				return
			}
			err := tr.Request(context.Background(), methodPasswordVaultStatus, nil, nil)
			require.ErrorIs(t, err, transport.ErrInvalidResponse)
			assert.NotErrorIs(t, err, ErrRequestFailed)

			assert.False(t, tr.Healthy(context.Background()))
			err = tr.Request(context.Background(), methodPasswordVaultStatus, nil, nil)
			assert.ErrorIs(t, err, ErrNotConnected)
		})
	}
}

// TestRequestRefusesAReplyWithoutAnID answers without an ID or with a null
// one: such a reply is refused for that reason, not read as one with ID zero,
// and disconnects the transport like one with another request's ID.
func TestRequestRefusesAReplyWithoutAnID(t *testing.T) {
	answers := map[string]string{
		"missing":       `{"jsonrpc":"2.0","result":{}}`,
		"null":          `{"jsonrpc":"2.0","id":null,"result":{}}`,
		"error/missing": `{"jsonrpc":"2.0","error":{"code":-32045,"message":"refused"}}`,
		"error/null":    `{"jsonrpc":"2.0","id":null,"error":{"code":-32045,"message":"refused"}}`,
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			resp, matched, err := decodeReply([]byte(answer), 0)
			require.Error(t, err)
			assert.False(t, matched, "the reply matched a request with ID zero")
			assert.Nil(t, resp)

			tr, _, ok := newVectorTransport(t, answer)
			if !ok {
				return
			}
			err = tr.Request(context.Background(), methodPasswordVaultStatus, nil, nil)
			require.ErrorIs(t, err, transport.ErrInvalidResponse)
			assert.NotErrorIs(t, err, ErrRequestFailed)
			assert.ErrorContains(t, err, "the response has no ID")

			assert.False(t, tr.Healthy(context.Background()))
			err = tr.Request(context.Background(), methodPasswordVaultStatus, nil, nil)
			assert.ErrorIs(t, err, ErrNotConnected)
		})
	}
}

// TestRequestKeepsTheConnectionForAMatchedReply answers with the request's own
// ID and an error that does not decode: the exchange is in step.
func TestRequestKeepsTheConnectionForAMatchedReply(t *testing.T) {
	tr, _, ok := newVectorTransport(t, `{"jsonrpc":"2.0","id":1,"error":{"code":-32045,"message":"refused","data":{"tries":2}}}`)
	if !ok {
		return
	}
	err := tr.Request(context.Background(), methodPasswordVaultStatus, nil, nil)
	require.ErrorIs(t, err, transport.ErrInvalidResponse)
	assert.True(t, tr.Healthy(context.Background()))
}

// garblingPhone answers every request with bytes the session cannot decrypt.
type garblingPhone struct {
	phoneTransport
}

func (*garblingPhone) Receive(context.Context) ([]byte, error) {
	return make([]byte, 64), nil
}

// TestRequestDisconnectsAfterAnUndecryptableReply checks that a reply whose
// ID cannot be read at all disconnects the transport too.
func TestRequestDisconnectsAfterAnUndecryptableReply(t *testing.T) {
	tr, phone, ok := newVectorTransport(t, `{}`)
	if !ok {
		return
	}
	tr.phoneUSB = &garblingPhone{phoneTransport: phone}

	err := tr.Request(context.Background(), methodPasswordVaultStatus, nil, nil)
	require.ErrorIs(t, err, transport.ErrInvalidResponse)
	err = tr.Request(context.Background(), methodPasswordVaultStatus, nil, nil)
	assert.ErrorIs(t, err, ErrNotConnected)
}

// slowPhone takes a request after sendDelay and answers it after delay, or
// does neither once the context of the operation has ended.
type slowPhone struct {
	phoneTransport
	sendDelay time.Duration
	delay     time.Duration
}

func (p *slowPhone) Send(ctx context.Context, message []byte) error {
	if err := waitFor(ctx, p.sendDelay); err != nil {
		return err
	}
	return p.phoneTransport.Send(ctx, message)
}

func (p *slowPhone) Receive(ctx context.Context) ([]byte, error) {
	if err := waitFor(ctx, p.delay); err != nil {
		return nil, err
	}
	return p.phoneTransport.Receive(ctx)
}

// waitFor waits for delay, or returns the cause of an earlier end of ctx.
func waitFor(ctx context.Context, delay time.Duration) error {
	if delay == 0 {
		return nil
	}
	select {
	case <-time.After(delay):
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// The times of the tests below, on synctest's clock: the ordinary timeout of
// the transport, and a phone whose user takes longer than that.
const (
	ordinaryTimeout = time.Second
	userDelay       = 3 * time.Second
)

// slowVerb is a call against a phone that gives it a valid answer.
type slowVerb struct {
	name   string
	answer string
	call   func(ctx context.Context, tr *Transport) error
}

// slowVerbs returns the verbs the phone may ask its user about, and all the
// others.
func slowVerbs(t *testing.T) (user, ordinary []slowVerb) {
	t.Helper()
	v := loadVaultVectors(t)
	for _, verb := range vaultVerbs(t, v) {
		user = append(user, slowVerb{verb.name, byID(t, v.Responses, verb.id).JSON, func(ctx context.Context, tr *Transport) error {
			_, err := verb.call(ctx, tr)
			return err
		}})
	}
	for _, op := range passwordSealStoreOps() {
		verb := slowVerb{op.name, `{"jsonrpc":"2.0","id":1,"result":{}}`, op.call}
		if op.method == methodPasswordStoreUnlock {
			user = append(user, verb)
		} else {
			ordinary = append(ordinary, verb)
		}
	}
	return user, ordinary
}

// runSlowVerb calls verb on a transport configured with timeout, against a
// phone with the delays of slow, and returns the call's error and how long it
// took on synctest's clock. The bool is false when newPairedTransport's is.
func runSlowVerb(t *testing.T, verb slowVerb, timeout time.Duration, slow slowPhone, newContext func() (context.Context, context.CancelFunc)) (time.Duration, bool, error) {
	t.Helper()
	tr, phone, ok := newVectorTransport(t, verb.answer)
	if !ok {
		return 0, false, nil
	}
	tr.config.Timeout = timeout
	slow.phoneTransport = phone
	tr.phoneUSB = &slow

	var took time.Duration
	var err error
	synctest.Test(t, func(*testing.T) {
		ctx, cancel := newContext()
		defer cancel()
		start := time.Now()
		err = verb.call(ctx, tr)
		took = time.Since(start)
	})
	return took, true, err
}

func noDeadline() (context.Context, context.CancelFunc) {
	return context.WithCancel(context.Background())
}

// TestUserVerbsOutlastTheOrdinaryTimeout checks that the vault verbs and the
// unlock have 120 seconds for the whole exchange with a phone that may ask its
// user first, whatever the transport's timeout, and that the other verbs keep
// that timeout for each of send and receive.
func TestUserVerbsOutlastTheOrdinaryTimeout(t *testing.T) {
	user, ordinary := slowVerbs(t)
	for _, verb := range user {
		t.Run(verb.name+"/late answer", func(t *testing.T) {
			took, ok, err := runSlowVerb(t, verb, ordinaryTimeout, slowPhone{delay: userDelay}, noDeadline)
			if !ok {
				return
			}
			require.NoError(t, err)
			assert.Equal(t, userDelay, took)
		})
		for name, tc := range map[string]struct {
			timeout time.Duration
			slow    slowPhone
		}{
			"no answer":                          {ordinaryTimeout, slowPhone{delay: time.Hour}},
			"no answer, longer ordinary timeout": {5 * time.Minute, slowPhone{delay: time.Hour}},
			"slow to take and to answer":         {ordinaryTimeout, slowPhone{sendDelay: 80 * time.Second, delay: 80 * time.Second}},
			"never takes the request":            {5 * time.Minute, slowPhone{sendDelay: time.Hour}},
		} {
			t.Run(verb.name+"/"+name, func(t *testing.T) {
				took, ok, err := runSlowVerb(t, verb, tc.timeout, tc.slow, noDeadline)
				if !ok {
					return
				}
				require.ErrorIs(t, err, transport.ErrConnectionFailed)
				assert.ErrorContains(t, err, pairingproto.ErrTimeout.Error())
				assert.Equal(t, 120*time.Second, took)
			})
		}
	}
	for _, verb := range ordinary {
		t.Run(verb.name+"/late answer", func(t *testing.T) {
			took, ok, err := runSlowVerb(t, verb, ordinaryTimeout, slowPhone{delay: userDelay}, noDeadline)
			if !ok {
				return
			}
			require.ErrorIs(t, err, transport.ErrConnectionFailed)
			assert.ErrorContains(t, err, pairingproto.ErrTimeout.Error())
			assert.Equal(t, ordinaryTimeout, took)
		})
		t.Run(verb.name+"/slow to take and to answer", func(t *testing.T) {
			const each = ordinaryTimeout * 4 / 5
			took, ok, err := runSlowVerb(t, verb, ordinaryTimeout, slowPhone{sendDelay: each, delay: each}, noDeadline)
			if !ok {
				return
			}
			require.NoError(t, err)
			assert.Equal(t, 2*each, took)
		})
	}
}

// TestUserVerbsEndWithTheCaller checks that an earlier deadline or cancel of
// the caller ends a verb that would wait for the phone's user.
func TestUserVerbsEndWithTheCaller(t *testing.T) {
	const early = 2 * ordinaryTimeout
	contexts := map[string]struct {
		newContext func() (context.Context, context.CancelFunc)
		want       error
	}{
		"deadline": {func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), early)
		}, context.DeadlineExceeded},
		"cancel": {func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(early, cancel)
			return ctx, cancel
		}, context.Canceled},
	}
	user, _ := slowVerbs(t)
	for _, verb := range user {
		for name, tc := range contexts {
			t.Run(verb.name+"/"+name, func(t *testing.T) {
				took, ok, err := runSlowVerb(t, verb, ordinaryTimeout, slowPhone{delay: userDelay}, tc.newContext)
				if !ok {
					return
				}
				require.ErrorIs(t, err, transport.ErrConnectionFailed)
				assert.ErrorContains(t, err, tc.want.Error())
				assert.Equal(t, early, took)
			})
		}
	}
}

// TestBusConfigAllowsTheLongestVerb checks that the bus's own timeout, which
// a longer one of the caller does not extend, does not end a verb early.
func TestBusConfigAllowsTheLongestVerb(t *testing.T) {
	for configured, want := range map[time.Duration]time.Duration{
		0:                120 * time.Second,
		30 * time.Second: 120 * time.Second,
		5 * time.Minute:  5 * time.Minute,
	} {
		tr, err := NewWithConfig(&transport.Config{Timeout: configured})
		require.NoError(t, err)
		assert.Equal(t, want, tr.busConfig().OperationTimeout, "configured %v", configured)
	}
}

// TestConnectKeepsTheOrdinaryTimeout connects to a phone that does not answer
// the handshake.
func TestConnectKeepsTheOrdinaryTimeout(t *testing.T) {
	key, ok := requireStaticKey(t)
	if !ok {
		return
	}
	t.Cleanup(key.Destroy)
	tr, err := NewWithConfig(&transport.Config{Timeout: 20 * time.Millisecond})
	require.NoError(t, err)
	tr.phoneUSB = &slowPhone{phoneTransport: &fakePhone{}, delay: testWait}
	tr.WithNoiseConfig(&NoiseConfig{LocalStaticPrivateKey: privateKeyBytes(t, key)})

	err = tr.Connect(context.Background())
	require.ErrorIs(t, err, transport.ErrConnectionFailed)
	assert.ErrorContains(t, err, pairingproto.ErrTimeout.Error())
}
