// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.

package usb

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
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
