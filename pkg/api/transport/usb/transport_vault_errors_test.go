// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.

package usb

import (
	"context"
	"errors"
	"fmt"
	"go/token"
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// phoneAnswering returns a fake phone that answers every request with the
// JSON-RPC error code.
func phoneAnswering(code int) *fakePhone {
	return &fakePhone{
		handler: func(req *pairingproto.Request) *pairingproto.Response {
			return &pairingproto.Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &pairingproto.RPCError{Code: code, Message: "refused by the phone"},
			}
		},
	}
}

// TestRequestMapsVaultErrorCodes proves each vault code in a phone's answer
// reaches the caller as the vault's own typed error (the one the server
// side of every other transport refuses with), as the pairingproto sentinel,
// and still as ErrRequestFailed.
func TestRequestMapsVaultErrorCodes(t *testing.T) {
	cases := []struct {
		code  int
		vault error
		proto error
	}{
		{pairingproto.ErrorCodeVaultNotInitialized, staticpw.ErrVaultNotInitialized, pairingproto.ErrVaultNotInitialized},
		{pairingproto.ErrorCodeVaultCredentialRejected, staticpw.ErrVaultCredentialRejected, pairingproto.ErrVaultCredentialRejected},
		{pairingproto.ErrorCodeVaultInvalidCredential, staticpw.ErrVaultInvalidCredential, pairingproto.ErrVaultInvalidCredential},
		{pairingproto.ErrorCodeVaultFactorNotFound, staticpw.ErrVaultFactorNotFound, pairingproto.ErrVaultFactorNotFound},
		{pairingproto.ErrorCodeVaultLastFactor, staticpw.ErrVaultLastFactor, pairingproto.ErrVaultLastFactor},
		{pairingproto.ErrorCodeVaultRecoveryFactor, staticpw.ErrVaultRecoveryFactor, pairingproto.ErrVaultRecoveryFactor},
		{pairingproto.ErrorCodeVaultPasskeyExists, staticpw.ErrVaultPasskeyExists, pairingproto.ErrVaultPasskeyExists},
		{pairingproto.ErrorCodeVaultKeyExists, staticpw.ErrVaultKeyExists, pairingproto.ErrVaultKeyExists},
		{pairingproto.ErrorCodeVaultRelyingPartyMismatch, staticpw.ErrVaultRelyingPartyMismatch, pairingproto.ErrVaultRelyingPartyMismatch},
		{pairingproto.ErrorCodeVaultPasskeyUnavailable, staticpw.ErrVaultPasskeyUnavailable, pairingproto.ErrVaultPasskeyUnavailable},
		{pairingproto.ErrorCodeVaultLocked, staticpw.ErrStoreLocked, pairingproto.ErrVaultLocked},
	}
	for _, tc := range cases {
		t.Run(tc.proto.Error(), func(t *testing.T) {
			tr, ok := newPairedTransport(t, phoneAnswering(tc.code))
			if !ok {
				return
			}

			err := tr.Request(context.Background(), "PasswordStoreUnlock", nil, nil)
			require.Error(t, err)
			assert.ErrorIs(t, err, tc.vault)
			assert.ErrorIs(t, err, tc.proto)
			assert.ErrorIs(t, err, ErrRequestFailed)
			assert.Contains(t, err.Error(), "refused by the phone")

			var vaultErr *VaultError
			require.ErrorAs(t, err, &vaultErr)
			assert.Equal(t, tc.code, vaultErr.Code)
			assert.Equal(t, "refused by the phone", vaultErr.Message)

			code, ok := pairingproto.VaultErrorCode(err)
			require.True(t, ok)
			assert.Equal(t, tc.code, code)
		})
	}
}

// TestRequestVaultRefusalIsVaultError proves a phone's vault refusal reaches
// the caller as a *VaultError, which errors.As reads the phone's code and
// message from, and that a refusal outside the vault block is not one.
func TestRequestVaultRefusalIsVaultError(t *testing.T) {
	for _, code := range []int{pairingproto.ErrorCodeVaultNotInitialized, pairingproto.ErrorCodeVaultCredentialRejected, pairingproto.ErrorCodeVaultLocked} {
		err := rpcError(&pairingproto.RPCError{Code: code, Message: "refused by the phone"})
		var vaultErr *VaultError
		require.ErrorAs(t, err, &vaultErr)
		assert.Equal(t, code, vaultErr.Code)
		assert.Equal(t, "refused by the phone", vaultErr.Message)
		assert.ErrorIs(t, err, ErrRequestFailed)
		assert.ErrorIs(t, err, vaultErrors[code])
		assert.ErrorIs(t, err, pairingproto.MapRPCError(&pairingproto.RPCError{Code: code}))
	}

	for _, code := range []int{pairingproto.ErrorCodePINLocked, pairingproto.ErrorCodeNotPaired, pairingproto.ErrorCodeKeyNotFound} {
		var vaultErr *VaultError
		assert.False(t, errors.As(rpcError(&pairingproto.RPCError{Code: code}), &vaultErr), "code %d", code)
	}

	tr, ok := newPairedTransport(t, phoneAnswering(pairingproto.ErrorCodeVaultLocked))
	if !ok {
		return
	}
	err := tr.Request(context.Background(), "PasswordStoreUnlock", nil, nil)
	var vaultErr *VaultError
	require.ErrorAs(t, err, &vaultErr)
	assert.Equal(t, pairingproto.ErrorCodeVaultLocked, vaultErr.Code)
}

// TestRequestUnknownCodeStaysGeneric proves a code that is not a vault code
// stays a generic RPC error: no vault sentinel matches it.
func TestRequestUnknownCodeStaysGeneric(t *testing.T) {
	tr, ok := newPairedTransport(t, phoneAnswering(-32999))
	if !ok {
		return
	}

	err := tr.Request(context.Background(), "PasswordStoreUnlock", nil, nil)
	require.ErrorIs(t, err, ErrRequestFailed)
	assert.NotErrorIs(t, err, staticpw.ErrVaultCredentialRejected)
	assert.NotErrorIs(t, err, staticpw.ErrStoreLocked)
	_, isVault := pairingproto.VaultErrorCode(err)
	assert.False(t, isVault)
	var vaultErr *VaultError
	assert.False(t, errors.As(err, &vaultErr), "a non-vault code must not be a *VaultError")
}

// TestRequestOtherKnownCodesStayGeneric proves a code pairingproto knows
// but outside the verify-user, vault and phone-only blocks (-32041 to
// -32065) keeps the answer it had before those blocks were mapped: a
// generic ErrRequestFailed detail carrying the code, matching no
// pairingproto sentinel.
func TestRequestOtherKnownCodesStayGeneric(t *testing.T) {
	cases := []struct {
		code  int
		proto error
	}{
		{pairingproto.ErrorCodeKeyNotFound, pairingproto.MapRPCError(&pairingproto.RPCError{Code: pairingproto.ErrorCodeKeyNotFound})},
		{pairingproto.ErrorCodeMethodNotFound, pairingproto.MapRPCError(&pairingproto.RPCError{Code: pairingproto.ErrorCodeMethodNotFound})},
		{pairingproto.ErrorCodeMessageTooLarge, pairingproto.ErrMessageTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.proto.Error(), func(t *testing.T) {
			tr, ok := newPairedTransport(t, phoneAnswering(tc.code))
			if !ok {
				return
			}

			err := tr.Request(context.Background(), "PasswordStoreUnlock", nil, nil)
			require.ErrorIs(t, err, ErrRequestFailed)
			assert.NotErrorIs(t, err, tc.proto)
			var detail *errs.Detail
			require.ErrorAs(t, err, &detail)
			assert.Contains(t, err.Error(), "refused by the phone")
		})
	}
}

// TestRequestReusedCodesKeepDetail proves a reused verify-user code
// (-32041 to -32043) keeps the *errs.Detail it carried before the phone-only
// block was mapped, with the phone's code and message, beside its
// pairingproto sentinel.
func TestRequestReusedCodesKeepDetail(t *testing.T) {
	cases := []struct {
		code  int
		proto error
	}{
		{pairingproto.ErrorCodeVerifyUserNotEnrolled, pairingproto.ErrUserVerificationNotEnrolled},
		{pairingproto.ErrorCodeVerifyUserLockout, pairingproto.ErrUserVerificationLockout},
		{pairingproto.ErrorCodeNotPaired, pairingproto.ErrNotPaired},
		{pairingproto.ErrorCodePINLocked, pairingproto.ErrPINLocked},
	}
	for _, tc := range cases {
		t.Run(tc.proto.Error(), func(t *testing.T) {
			tr, ok := newPairedTransport(t, phoneAnswering(tc.code))
			if !ok {
				return
			}

			err := tr.Request(context.Background(), "local.generateKey", nil, nil)
			require.Error(t, err)
			assert.ErrorIs(t, err, tc.proto)
			assert.ErrorIs(t, err, ErrRequestFailed)
			var detail *errs.Detail
			require.ErrorAs(t, err, &detail)
			assert.Equal(t, ErrRequestFailed, detail.Err)
			assert.Equal(t, fmt.Sprintf("[%d] refused by the phone", tc.code), detail.Detail)
		})
	}
}

// TestRequestMapsPhoneErrorCodes proves each phone-only code, and each code
// the phone reuses from local.verifyUser, reaches the caller as its
// pairingproto sentinel and still as ErrRequestFailed, not as a bare
// ErrRequestFailed.
func TestRequestMapsPhoneErrorCodes(t *testing.T) {
	cases := []struct {
		code  int
		proto error
	}{
		{pairingproto.ErrorCodeKeyGenerationFailed, pairingproto.ErrKeyGenerationFailed},
		{pairingproto.ErrorCodeSigningFailed, pairingproto.ErrSigningFailed},
		{pairingproto.ErrorCodeEncryptionFailed, pairingproto.ErrEncryptionFailed},
		{pairingproto.ErrorCodeStrongBoxUnavailable, pairingproto.ErrStrongBoxUnavailable},
		{pairingproto.ErrorCodeSessionExpired, pairingproto.ErrSessionExpired},
		{pairingproto.ErrorCodeRateLimited, pairingproto.ErrRateLimited},
		{pairingproto.ErrorCodeExportFailed, pairingproto.ErrExportFailed},
		{pairingproto.ErrorCodeDeviceAttestationRequired, pairingproto.ErrDeviceAttestationRequired},
		{pairingproto.ErrorCodePINRequired, pairingproto.ErrPINRequired},
		{pairingproto.ErrorCodePINIncorrect, pairingproto.ErrPINIncorrect},
		{pairingproto.ErrorCodePINLocked, pairingproto.ErrPINLocked},
		{pairingproto.ErrorCodeVerifyUserNotEnrolled, pairingproto.ErrUserVerificationNotEnrolled},
		{pairingproto.ErrorCodeVerifyUserLockout, pairingproto.ErrUserVerificationLockout},
		{pairingproto.ErrorCodeNotPaired, pairingproto.ErrNotPaired},
	}
	for _, tc := range cases {
		t.Run(tc.proto.Error(), func(t *testing.T) {
			tr, ok := newPairedTransport(t, phoneAnswering(tc.code))
			if !ok {
				return
			}

			err := tr.Request(context.Background(), "local.sign", nil, nil)
			require.Error(t, err)
			assert.ErrorIs(t, err, tc.proto)
			assert.ErrorIs(t, err, ErrRequestFailed)
			assert.Contains(t, err.Error(), "refused by the phone")
			_, isVault := pairingproto.VaultErrorCode(err)
			assert.False(t, isVault)
		})
	}
}

// TestRequestRefusalTypeIsNotAPI proves a phone's refusal outside the vault
// block reaches the caller as a value of no exported type of this package:
// callers match it with errors.Is on the sentinels. A vault refusal is the
// one exported type, VaultError (TestRequestVaultRefusalIsVaultError).
func TestRequestRefusalTypeIsNotAPI(t *testing.T) {
	for _, code := range []int{
		pairingproto.ErrorCodePINRequired,
		pairingproto.ErrorCodeNotPaired,
		-32999,
	} {
		tr, ok := newPairedTransport(t, phoneAnswering(code))
		if !ok {
			return
		}
		err := tr.Request(context.Background(), "local.sign", nil, nil)
		require.Error(t, err)

		typ := reflect.TypeOf(err)
		for typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		if typ.PkgPath() == reflect.TypeOf((*Transport)(nil)).Elem().PkgPath() {
			assert.False(t, token.IsExported(typ.Name()), "code %d: refusal type %s is exported", code, typ.Name())
		}
	}
}

// TestPasswordStoreUnlockReturnsVaultError proves a caller of a typed vault
// method, not only of Request, receives the phone's refusal as a *VaultError
// carrying the code and message.
func TestPasswordStoreUnlockReturnsVaultError(t *testing.T) {
	tr, ok := newPairedTransport(t, phoneAnswering(pairingproto.ErrorCodeVaultCredentialRejected))
	if !ok {
		return
	}

	err := tr.PasswordStoreUnlock(context.Background(), &transport.PasswordStoreUnlockRequest{
		PasswordVaultCredential: transport.PasswordVaultCredential{Factor: "passphrase", Passphrase: "correct horse"},
	})
	var vaultErr *VaultError
	require.ErrorAs(t, err, &vaultErr)
	assert.Equal(t, pairingproto.ErrorCodeVaultCredentialRejected, vaultErr.Code)
	assert.Equal(t, "refused by the phone", vaultErr.Message)
	assert.ErrorIs(t, err, staticpw.ErrVaultCredentialRejected)
}
