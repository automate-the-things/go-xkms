// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-or-later

package authenticator

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator/keybackend"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
)

// errUserNotVerified is what the verifying backend below answers when it is
// told to refuse.
var errUserNotVerified = errors.New("test: user not verified")

// verifyingKeyBackend is a key backend with a built-in user verification
// method (keybackend.UserVerifier, ruling 167). It records each call and the
// RP ID it was asked for, and answers with err.
type verifyingKeyBackend struct {
	mockUVKeyBackend
	err   error
	calls int
	rpID  string
	// wait, when set, holds VerifyUser as a user being asked on another
	// device would.
	wait func(ctx context.Context)
}

var _ keybackend.UserVerifier = (*verifyingKeyBackend)(nil)

func (b *verifyingKeyBackend) VerifyUser(ctx context.Context, rpID string) error {
	if b.wait != nil {
		b.wait(ctx)
	}
	b.calls++
	b.rpID = rpID
	return b.err
}

func newVerifyingAuthenticator(t *testing.T, backend *verifyingKeyBackend) *Authenticator {
	t.Helper()
	auth, err := NewAuthenticator(&Config{
		UserPresenceHandler: NewAutoGrantHandler(),
		Storage:             NewMemoryStorage(),
		EnablePIN:           true,
		PINMinLength:        4,
		PINMaxRetries:       8,
		SupportedAlgorithms: []int{COSEAlgES256},
		KeyBackend:          backend,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, auth.Close()) })
	require.NoError(t, initKeyAgreement(t, auth))
	return auth
}

// uvTokenRequest builds a getPinUvAuthTokenUsingUvWithPermissions request
// under protocol and returns it with the key the token comes back under. An
// empty rpID leaves the optional rpId parameter out.
func uvTokenRequest(t *testing.T, auth *Authenticator, protocol uint8, permissions uint8, rpID string) ([]byte, []byte) {
	t.Helper()

	auth.mu.Lock()
	var platformCOSE, key []byte
	var err error
	if protocol == PINProtocol2 {
		platformCOSE, _, key, err = auth.generatePlatformKeyAgreementV2()
	} else {
		platformCOSE, key, err = auth.generatePlatformKeyAgreement()
	}
	auth.mu.Unlock()
	require.NoError(t, err)

	var platformCOSEMap map[int]interface{}
	require.NoError(t, cbor.Unmarshal(platformCOSE, &platformCOSEMap))

	request := map[int]interface{}{
		clientPINKeyPinUvAuthProtocol: protocol,
		clientPINKeySubCommand:        ClientPINSubCmdGetPinUvAuthTokenUsingUvWithPermissions,
		clientPINKeyKeyAgreement:      platformCOSEMap,
		clientPINKeyPermissions:       permissions,
	}
	if rpID != "" {
		request[clientPINKeyPermissionsRPID] = rpID
	}
	reqBytes, err := cbor.Marshal(request)
	require.NoError(t, err)
	return reqBytes, key
}

// TestGetPinUvAuthTokenUsingUv_MintsAfterVerification is the working case:
// the backend verified the user, so a token is minted with the requested
// permissions and returned encrypted under the platform's shared secret.
func TestGetPinUvAuthTokenUsingUv_MintsAfterVerification(t *testing.T) {
	for _, protocol := range []uint8{PINProtocol1, PINProtocol2} {
		t.Run(fmt.Sprintf("protocol %d", protocol), func(t *testing.T) {
			backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
			auth := newVerifyingAuthenticator(t, backend)
			auth.state.SetUVRetries(1)

			reqBytes, key := uvTokenRequest(t, auth, protocol, PINPermissionCredentialMgmt, "example.com")
			resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
			require.NoError(t, err)
			require.Equal(t, byte(StatusOK), resp[0])
			require.Equal(t, 1, backend.calls)
			require.Equal(t, "example.com", backend.rpID, "the user is asked on behalf of the token's RP (ruling 180)")

			var body map[int][]byte
			require.NoError(t, cbor.Unmarshal(resp[1:], &body))
			token, err := decryptData(key, protocol, body[clientPINResponseKeyPinUvAuthToken])
			require.NoError(t, err)
			require.Equal(t, auth.GetPinUvAuthToken(), token)

			auth.mu.RLock()
			perms := auth.pinState.protocol.tokenPermissions
			rpID := auth.pinState.protocol.tokenRPID
			verified := auth.pinState.protocol.tokenUserVerified
			auth.mu.RUnlock()
			require.Equal(t, uint8(PINPermissionCredentialMgmt), perms)
			require.Equal(t, "example.com", rpID)
			require.True(t, verified)
			require.Equal(t, DefaultUVRetries, auth.state.UVRetries(), "a verification resets uvRetries")
		})
	}
}

// TestGetPinUvAuthTokenUsingUv_AuthenticatorWidePermissionNamesNoRP pins the
// consent scope: a permission whose rpId CTAP 2.1 §6.5.5.7 ignores carries
// authenticator-wide authority, so the user is never asked on behalf of the
// RP the request names. A credentialMgmt token, which §6.8 scopes to its
// rpId, is still asked for on behalf of that RP.
func TestGetPinUvAuthTokenUsingUv_AuthenticatorWidePermissionNamesNoRP(t *testing.T) {
	tests := []struct {
		name        string
		permissions uint8
		wantRPID    string
	}{
		{"authenticatorConfig", PINPermissionAuthenticatorCfg, ""},
		{"largeBlobWrite", PINPermissionLargeBlobWrite, ""},
		{"credentialMgmt with authenticatorConfig", PINPermissionCredentialMgmt | PINPermissionAuthenticatorCfg, ""},
		{"makeCredential with authenticatorConfig", PINPermissionMakeCredential | PINPermissionAuthenticatorCfg, ""},
		{"credentialMgmt", PINPermissionCredentialMgmt, "example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
			auth := newVerifyingAuthenticator(t, backend)

			reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, tt.permissions, "example.com")
			resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
			require.NoError(t, err)
			require.Equal(t, byte(StatusOK), resp[0])
			require.Equal(t, 1, backend.calls)
			require.Equal(t, tt.wantRPID, backend.rpID)
		})
	}
}

// TestGetPinUvAuthTokenUsingUv_TokenDrivesCredentialManagementWithoutPIN
// spends a token minted by built-in user verification on an authenticator
// that has no PIN: credential management accepts it rather than answering
// CTAP2_ERR_PIN_NOT_SET before the token is ever checked.
func TestGetPinUvAuthTokenUsingUv_TokenDrivesCredentialManagementWithoutPIN(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
	auth := newVerifyingAuthenticator(t, backend)
	auth.config.EnableCredentialManagement = true
	require.False(t, auth.IsPINSet())

	cred := createCredMgmtTestCredential(t, "example.com", "Example", "user1", "alice", "Alice", true)
	require.NoError(t, auth.storage.Store(cred))

	reqBytes, key := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "")
	resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])
	var body map[int][]byte
	require.NoError(t, cbor.Unmarshal(resp[1:], &body))
	token, err := decryptData(key, PINProtocol2, body[clientPINResponseKeyPinUvAuthToken])
	require.NoError(t, err)

	data := buildCredMgmtRequestV2(t, token, CredMgmtDeleteCredential, map[int]interface{}{
		credMgmtParamCredentialID: map[string]interface{}{"type": "public-key", "id": cred.CredentialID},
	})
	resp, err = auth.ProcessCBOR(CmdCredentialManagement, data)
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])

	_, err = auth.storage.Load(cred.CredentialID)
	require.ErrorIs(t, err, ErrCredentialNotFound)
}

// TestCredentialManagementWithoutPINOrToken keeps CTAP2_ERR_PIN_NOT_SET for a
// request no token can authorize on an authenticator with no PIN.
func TestCredentialManagementWithoutPINOrToken(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
	auth := newVerifyingAuthenticator(t, backend)
	auth.config.EnableCredentialManagement = true

	data := buildCredMgmtRequestV2(t, make([]byte, PINTokenSize), CredMgmtEnumerateRPsBegin, nil)
	resp, err := auth.ProcessCBOR(CmdCredentialManagement, data)
	require.ErrorIs(t, err, ErrPINNotSet)
	require.Equal(t, byte(StatusPINNotSet), resp[0])
}

// TestGetPinUvAuthTokenUsingUv_NoRPAsksWithoutOne pins that a request for
// permissions that are not RP-scoped, which carries no rpId, reaches the
// verifier with an empty RP ID rather than one the platform did not send.
func TestGetPinUvAuthTokenUsingUv_NoRPAsksWithoutOne(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
	auth := newVerifyingAuthenticator(t, backend)

	reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "")
	resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)

	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])
	require.Equal(t, 1, backend.calls)
	require.Empty(t, backend.rpID)
}

// TestGetPinUvAuthTokenUsingUv_RPScopedPermissionNeedsRPID pins that a
// request for makeCredential or getAssertion without an rpId is refused with
// CTAP2_ERR_MISSING_PARAMETER before the user is asked: the user would be
// consenting for no RP, and the token would bind to whichever RP used it
// first.
func TestGetPinUvAuthTokenUsingUv_RPScopedPermissionNeedsRPID(t *testing.T) {
	for _, permissions := range []uint8{
		PINPermissionMakeCredential,
		PINPermissionGetAssertion,
		PINPermissionGetAssertion | PINPermissionCredentialMgmt,
	} {
		t.Run(fmt.Sprintf("permissions %#x", permissions), func(t *testing.T) {
			backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
			auth := newVerifyingAuthenticator(t, backend)

			reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, permissions, "")
			resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)

			require.ErrorIs(t, err, ErrMissingRPID)
			require.Equal(t, []byte{byte(StatusMissingParameter)}, resp)
			require.Zero(t, backend.calls, "the user is never asked for a token with no RP")
			require.Nil(t, auth.GetPinUvAuthToken())
			require.Equal(t, DefaultUVRetries, auth.state.UVRetries())
		})
	}

	t.Run("with an rpId", func(t *testing.T) {
		backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
		auth := newVerifyingAuthenticator(t, backend)

		reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionGetAssertion, "example.com")
		resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)

		require.NoError(t, err)
		require.Equal(t, byte(StatusOK), resp[0])
		require.Equal(t, "example.com", backend.rpID)
		auth.mu.RLock()
		rpID := auth.pinState.protocol.tokenRPID
		auth.mu.RUnlock()
		require.Equal(t, "example.com", rpID, "the token is bound to the RP the user was asked for")
	})
}

// TestGetPinUvAuthTokenUsingUv_OverlongRPIDSpendsNoRetry pins that an rpId
// the verifier cannot name to the user is a parameter error answered before
// the user is asked, not a failed verification that spends uvRetries.
func TestGetPinUvAuthTokenUsingUv_OverlongRPIDSpendsNoRetry(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
	auth := newVerifyingAuthenticator(t, backend)
	rpID := strings.Repeat("a", pairingproto.VerifyUserRPNameMaxLen+1)

	for range 3 {
		reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionGetAssertion, rpID)
		resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)

		require.ErrorIs(t, err, ErrInvalidParameter)
		require.Equal(t, []byte{byte(StatusInvalidParameter)}, resp)
	}
	require.Zero(t, backend.calls, "the user is never asked for an RP the verifier cannot name")
	require.Nil(t, auth.GetPinUvAuthToken())
	require.Equal(t, DefaultUVRetries, auth.state.UVRetries())
}

func TestGetPinUvAuthTokenUsingUv_LongDomainRPIDMintsToken(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
	auth := newVerifyingAuthenticator(t, backend)
	rpID := strings.Repeat("a", 40) + "." + strings.Repeat("b", 20) + ".example.com"
	require.Greater(t, len(rpID), pairingproto.VerifyUserRPNameMaxLen)

	reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionGetAssertion, rpID)
	resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])
	require.Equal(t, 1, backend.calls)
	require.NoError(t, pairingproto.ValidateVerifyUserRPName(backend.rpID))
	require.True(t, strings.HasSuffix(backend.rpID, "."+strings.Repeat("b", 20)+".example.com"), "the prompt keeps the registrable domain")

	auth.mu.RLock()
	tokenRPID := auth.pinState.protocol.tokenRPID
	auth.mu.RUnlock()
	require.Equal(t, rpID, tokenRPID, "the token binds the full RP ID")
}

// TestGetPinUvAuthTokenUsingUv_RegistrableDomainTooLongIsRefused pins that an
// RP ID whose registrable domain alone does not fit the prompt is refused
// before the user is asked: shortening it would show the same prompt for
// distinct domains while the token binds the full RP ID.
func TestGetPinUvAuthTokenUsingUv_RegistrableDomainTooLongIsRefused(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
	auth := newVerifyingAuthenticator(t, backend)
	rpID := strings.Repeat("a", 63) + ".com"

	reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionGetAssertion, rpID)
	resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
	require.ErrorIs(t, err, ErrInvalidParameter)
	require.Equal(t, []byte{byte(StatusInvalidParameter)}, resp)
	require.Zero(t, backend.calls, "the user is never shown a prompt without the registrable domain")
	require.Nil(t, auth.GetPinUvAuthToken())
	require.Equal(t, DefaultUVRetries, auth.state.UVRetries())
}

// TestGetPinUvAuthTokenUsingUv_VerifierRefusalBlocksMinting pins that a
// refused verification mints nothing, answers CTAP2_ERR_UV_INVALID, spends a
// retry, and leaves an outstanding token as it was.
func TestGetPinUvAuthTokenUsingUv_VerifierRefusalBlocksMinting(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}, err: errUserNotVerified}
	auth := newVerifyingAuthenticator(t, backend)
	want := append([]byte(nil), installOutstandingToken(t, auth)...)

	reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
	resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)

	require.ErrorIs(t, err, ErrUVInvalid)
	require.ErrorIs(t, err, errUserNotVerified)
	require.Equal(t, []byte{byte(StatusUVInvalid)}, resp)
	require.Equal(t, want, auth.GetPinUvAuthToken(), "a refusal must not replace the outstanding token")
	require.Equal(t, DefaultUVRetries-1, auth.state.UVRetries())
}

// TestGetPinUvAuthTokenUsingUv_FailureKeepsTheTokenProtocol checks that a
// UV request refused under another PIN protocol leaves the outstanding
// token verified under the protocol it was issued for: protocol 2's full
// 32-byte HMAC, not protocol 1's 16 bytes.
func TestGetPinUvAuthTokenUsingUv_FailureKeepsTheTokenProtocol(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
	auth := newVerifyingAuthenticator(t, backend)

	reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
	resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
	require.NoError(t, err)
	require.Equal(t, byte(StatusOK), resp[0])
	token := append([]byte(nil), auth.GetPinUvAuthToken()...)

	backend.err = errUserNotVerified
	reqBytes, _ = uvTokenRequest(t, auth, PINProtocol1, PINPermissionCredentialMgmt, "example.com")
	_, err = auth.ProcessCBOR(CmdClientPIN, reqBytes)
	require.ErrorIs(t, err, ErrUVInvalid)
	require.Equal(t, token, auth.GetPinUvAuthToken(), "a refusal must not replace the outstanding token")

	clientDataHash := sha256.Sum256([]byte("example.com request"))
	mac := hmac.New(sha256.New, token)
	mac.Write(clientDataHash[:])
	require.True(t, auth.VerifyPinUvAuthToken(clientDataHash[:], mac.Sum(nil)),
		"the outstanding protocol 2 token still verifies with its 32-byte HMAC")
}

// TestPINTokenRestoresUVRetries covers CTAP 2.1 §6.5.5.5 and §6.5.5.7.1: a
// matching PIN sets uvRetries back to its maximum, so built-in user
// verification blocked by failed ceremonies works again without a reset.
func TestPINTokenRestoresUVRetries(t *testing.T) {
	const pin = "1234"
	tests := []struct {
		name       string
		subCommand uint8
		extra      map[int]interface{}
	}{
		{name: "getPinToken", subCommand: ClientPINSubCmdGetPINToken},
		{
			name:       "getPinUvAuthTokenUsingPinWithPermissions",
			subCommand: ClientPINSubCmdGetPinUvAuthTokenUsingPinWithPermissions,
			extra: map[int]interface{}{
				clientPINKeyPermissions:     PINPermissionCredentialMgmt,
				clientPINKeyPermissionsRPID: "example.com",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}, err: errUserNotVerified}
			auth := newVerifyingAuthenticator(t, backend)
			require.NoError(t, auth.SetInitialPIN([]byte(pin)))

			for range DefaultUVRetries {
				reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
				_, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
				require.Error(t, err)
			}
			require.Equal(t, 0, auth.state.UVRetries())

			require.NoError(t, initKeyAgreement(t, auth))
			auth.mu.Lock()
			platformCOSE, _, aesKey, err := auth.generatePlatformKeyAgreementV2()
			auth.mu.Unlock()
			require.NoError(t, err)
			pinHashEnc, err := encryptPINHashV2(aesKey, pin)
			require.NoError(t, err)
			req := map[int]interface{}{
				clientPINKeyPinUvAuthProtocol: PINProtocol2,
				clientPINKeySubCommand:        tt.subCommand,
				clientPINKeyKeyAgreement:      rawCOSEToMap(t, platformCOSE),
				clientPINKeyPinHashEnc:        pinHashEnc,
			}
			for key, value := range tt.extra {
				req[key] = value
			}
			reqBytes, err := cbor.Marshal(req)
			require.NoError(t, err)
			resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
			require.NoError(t, err)
			require.Equal(t, byte(StatusOK), resp[0])
			require.Equal(t, DefaultUVRetries, auth.state.UVRetries())

			backend.err = nil
			reqBytes, _ = uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
			resp, err = auth.ProcessCBOR(CmdClientPIN, reqBytes)
			require.NoError(t, err)
			require.Equal(t, byte(StatusOK), resp[0], "built-in UV works again after the PIN")
		})
	}
}

// TestGetPinUvAuthTokenUsingUv_Blocked pins the uvRetries counter: the last
// failed verification answers CTAP2_ERR_UV_BLOCKED, and once it is spent the
// user is never asked again.
func TestGetPinUvAuthTokenUsingUv_Blocked(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}, err: errUserNotVerified}
	auth := newVerifyingAuthenticator(t, backend)
	auth.state.SetUVRetries(1)

	reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
	_, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
	require.ErrorIs(t, err, ErrUVBlocked)

	backend.err = nil
	reqBytes, _ = uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
	resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
	require.ErrorIs(t, err, ErrUVBlocked)
	require.Equal(t, []byte{byte(StatusUVBlocked)}, resp)
	require.Equal(t, 1, backend.calls, "a blocked authenticator must not run the ceremony")
	require.Nil(t, auth.GetPinUvAuthToken())
}

// TestGetPinUvAuthTokenUsingUv_CancelSpendsNoRetry pins that a platform
// cancelling the request is not a failed verification.
func TestGetPinUvAuthTokenUsingUv_CancelSpendsNoRetry(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}, err: context.Canceled}
	auth := newVerifyingAuthenticator(t, backend)

	reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
	resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)

	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, []byte{byte(StatusKeepaliveCancel)}, resp)
	require.Equal(t, DefaultUVRetries, auth.state.UVRetries())
	require.Nil(t, auth.GetPinUvAuthToken())
}

// A verifier may finish after the host cancelled the command: the phone
// verifier's revocation list download does not follow the command context. A
// nil answer that arrives after the cancel mints no token and restores no
// retry.
func TestGetPinUvAuthTokenUsingUv_CancelDuringVerificationMintsNoToken(t *testing.T) {
	asked := make(chan struct{})
	release := make(chan struct{})
	backend := &verifyingKeyBackend{
		mockUVKeyBackend: mockUVKeyBackend{handlesUV: true},
		wait: func(context.Context) {
			close(asked)
			<-release
		},
	}
	auth := newVerifyingAuthenticator(t, backend)
	auth.mu.Lock()
	spent := auth.state.DecrementUVRetries()
	auth.mu.Unlock()

	reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type result struct {
		resp []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := auth.ProcessCBORWithContext(ctx, CmdClientPIN, reqBytes)
		done <- result{resp: resp, err: err}
	}()

	<-asked
	cancel()
	close(release)
	got := <-done

	require.ErrorIs(t, got.err, context.Canceled)
	require.Equal(t, []byte{byte(StatusKeepaliveCancel)}, got.resp)
	require.Equal(t, 1, backend.calls)
	require.Equal(t, spent, auth.state.UVRetries())
	require.Nil(t, auth.GetPinUvAuthToken())
}

// TestGetPinUvAuthTokenUsingUv_DismissedPromptSpendsNoRetry pins that a user
// dismissing the prompt on the verifier is not a failed verification: it
// mints nothing, answers CTAP2_ERR_OPERATION_DENIED, and spends no uvRetries,
// however often the prompt is dismissed.
func TestGetPinUvAuthTokenUsingUv_DismissedPromptSpendsNoRetry(t *testing.T) {
	dismissed := &keybackend.SentinelCauseError{
		Sentinel: keybackend.ErrUserVerificationCancelled,
		Cause:    errors.New("test: user dismissed the prompt"),
	}
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}, err: dismissed}
	auth := newVerifyingAuthenticator(t, backend)

	for range DefaultUVRetries {
		reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
		resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)

		require.ErrorIs(t, err, keybackend.ErrUserVerificationCancelled)
		require.ErrorIs(t, err, ErrOperationDenied)
		require.NotErrorIs(t, err, ErrUVInvalid)
		require.NotErrorIs(t, err, ErrUVBlocked)
		require.Equal(t, []byte{byte(StatusOperationDenied)}, resp)
		require.Equal(t, DefaultUVRetries, auth.state.UVRetries(), "a dismissed prompt is not a failed verification")
		require.Nil(t, auth.GetPinUvAuthToken())
	}
	require.Equal(t, DefaultUVRetries, backend.calls, "the user is still asked after dismissing a prompt")
}

// TestGetPinUvAuthTokenUsingUv_UnavailableSpendsNoRetry pins that a verifier
// which could not reach a decision — the phone dropped, the exchange timed
// out, the revocation list was unreachable — mints nothing, answers
// CTAP1_ERR_OTHER, and spends no uvRetries, so an outage cannot block the
// ceremony. A refusal after it still spends one.
func TestGetPinUvAuthTokenUsingUv_UnavailableSpendsNoRetry(t *testing.T) {
	unavailable := &keybackend.SentinelCauseError{
		Sentinel: keybackend.ErrUserVerificationUnavailable,
		Cause:    errors.New("test: phone disconnected"),
	}
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}, err: unavailable}
	auth := newVerifyingAuthenticator(t, backend)
	auth.state.SetUVRetries(1)

	for range 3 {
		reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
		resp, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)

		require.ErrorIs(t, err, keybackend.ErrUserVerificationUnavailable)
		require.NotErrorIs(t, err, ErrUVInvalid)
		require.NotErrorIs(t, err, ErrUVBlocked)
		require.Equal(t, []byte{byte(StatusOtherError)}, resp)
		require.Equal(t, 1, auth.state.UVRetries(), "an outage is not a failed verification")
		require.Nil(t, auth.GetPinUvAuthToken())
	}
	require.Equal(t, 3, backend.calls, "the user is still asked once the outage clears")

	backend.err = errUserNotVerified
	reqBytes, _ := uvTokenRequest(t, auth, PINProtocol2, PINPermissionCredentialMgmt, "example.com")
	_, err := auth.ProcessCBOR(CmdClientPIN, reqBytes)
	require.ErrorIs(t, err, ErrUVBlocked, "a real refusal still spends the retry")
}

// TestGetPinUvAuthTokenUsingUv_MalformedRequestNeverPrompts pins that the
// checks before the ceremony run first: the user is not asked to verify for a
// request that cannot mint a token.
func TestGetPinUvAuthTokenUsingUv_MalformedRequestNeverPrompts(t *testing.T) {
	tests := []struct {
		name    string
		request map[int]interface{}
		want    error
	}{
		{
			name: "no permissions",
			request: map[int]interface{}{
				clientPINKeyPinUvAuthProtocol: PINProtocol2,
				clientPINKeySubCommand:        ClientPINSubCmdGetPinUvAuthTokenUsingUvWithPermissions,
			},
			want: ErrInvalidParameter,
		},
		{
			name: "no key agreement",
			request: map[int]interface{}{
				clientPINKeyPinUvAuthProtocol: PINProtocol2,
				clientPINKeySubCommand:        ClientPINSubCmdGetPinUvAuthTokenUsingUvWithPermissions,
				clientPINKeyPermissions:       PINPermissionCredentialMgmt,
			},
			want: ErrMissingKeyAgreement,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
			auth := newVerifyingAuthenticator(t, backend)

			reqBytes, err := cbor.Marshal(tt.request)
			require.NoError(t, err)
			_, err = auth.ProcessCBOR(CmdClientPIN, reqBytes)

			require.ErrorIs(t, err, tt.want)
			require.Zero(t, backend.calls)
			require.Nil(t, auth.GetPinUvAuthToken())
		})
	}
}

// TestGetInfo_UserVerifierAdvertisesUvWithToken pins that a key backend with
// a built-in user verification method advertises uv=true beside
// pinUvAuthToken, the CTAP 2.1 promise of
// getPinUvAuthTokenUsingUvWithPermissions (§6.4).
func TestGetInfo_UserVerifierAdvertisesUvWithToken(t *testing.T) {
	backend := &verifyingKeyBackend{mockUVKeyBackend: mockUVKeyBackend{handlesUV: true}}
	auth, err := NewAuthenticator(&Config{
		UserPresenceHandler:        NewAutoGrantHandler(),
		Storage:                    NewMemoryStorage(),
		EnablePIN:                  true,
		EnableCredentialManagement: true,
		PINMinLength:               4,
		PINMaxRetries:              8,
		SupportedAlgorithms:        []int{COSEAlgES256},
		KeyBackend:                 backend,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, auth.Close()) })

	options := auth.getOptions()
	require.True(t, options["uv"])
	require.True(t, options["pinUvAuthToken"])
}
