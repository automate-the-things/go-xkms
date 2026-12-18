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

package pairingproto

import (
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// vaultErrorCodeTable pins every vault error code to its wire number and its
// sentinel. The numbers are wire contract with the phone: they never move.
var vaultErrorCodeTable = []struct {
	name     string
	code     int
	number   int
	sentinel error
}{
	{"not initialized", ErrorCodeVaultNotInitialized, -32044, ErrVaultNotInitialized},
	{"credential rejected", ErrorCodeVaultCredentialRejected, -32045, ErrVaultCredentialRejected},
	{"invalid credential", ErrorCodeVaultInvalidCredential, -32046, ErrVaultInvalidCredential},
	{"factor not found", ErrorCodeVaultFactorNotFound, -32047, ErrVaultFactorNotFound},
	{"last factor", ErrorCodeVaultLastFactor, -32048, ErrVaultLastFactor},
	{"recovery factor", ErrorCodeVaultRecoveryFactor, -32049, ErrVaultRecoveryFactor},
	{"passkey exists", ErrorCodeVaultPasskeyExists, -32050, ErrVaultPasskeyExists},
	{"key exists", ErrorCodeVaultKeyExists, -32051, ErrVaultKeyExists},
	{"relying party mismatch", ErrorCodeVaultRelyingPartyMismatch, -32052, ErrVaultRelyingPartyMismatch},
	{"passkey unavailable", ErrorCodeVaultPasskeyUnavailable, -32053, ErrVaultPasskeyUnavailable},
	{"store locked", ErrorCodeVaultLocked, -32054, ErrVaultLocked},
}

func TestVaultErrorCodes_RoundTrip(t *testing.T) {
	for _, tc := range vaultErrorCodeTable {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.number, tc.code, "a vault error code changed its number")

			err := MapRPCError(&RPCError{Code: tc.code, Message: tc.name})
			require.ErrorIs(t, err, tc.sentinel)

			code, ok := VaultErrorCode(err)
			require.True(t, ok)
			assert.Equal(t, tc.code, code)

			wrapped := fmt.Errorf("vault: %w", tc.sentinel)
			code, ok = VaultErrorCode(wrapped)
			require.True(t, ok, "a wrapped sentinel keeps its code")
			assert.Equal(t, tc.code, code)
		})
	}
}

func TestVaultErrorCodes_Distinct(t *testing.T) {
	// Every code already on the wire, the vault codes must collide with none.
	existing := []int{
		ErrorCodeParseError, ErrorCodeInvalidRequest, ErrorCodeMethodNotFound,
		ErrorCodeInvalidParams, ErrorCodeInternalError,
		ErrorCodeKeyNotFound, ErrorCodeUserCancelled, ErrorCodeBiometricFailed,
		ErrorCodeKeyExists, ErrorCodeUnsupportedAlg, ErrorCodeInvalidCredID,
		ErrorCodeStorageFull, ErrorCodeOperationTimeout, ErrorCodeBackendDenied,
		ErrorCodeAttestFailed, ErrorCodeAttestUnsupported, ErrorCodeOperationDenied,
		ErrorCodeInvalidPublicKey, ErrorCodeDecryptFailed, ErrorCodeHMACFailed,
		ErrorCodeECDHFailed, ErrorCodeInvalidFormat, ErrorCodePairingRejected,
		ErrorCodeShareDenied, ErrorCodeShareNotExportable,
		ErrorCodeBackupFailed, ErrorCodeBackupRestore, ErrorCodeBackupNotFound,
		ErrorCodeOATHNotFound, ErrorCodeOATHGenerate, ErrorCodeOATHStore,
		ErrorCodePIVSlotNotFound, ErrorCodePIVSlotOccupied, ErrorCodePIVSignFailed,
		ErrorCodePIVInvalidSlot,
		ErrorCodeSyncFailed, ErrorCodeSyncConflict, ErrorCodeSyncRemoteUnavail,
		ErrorCodeSyncNoData, ErrorCodeSyncVersionMismatch,
		ErrorCodeFeatureUnavailable, ErrorCodeNotApplicable,
		ErrorCodeAttestProtocolDowngrade, ErrorCodeSyncApprovalRequired,
		ErrorCodeSyncNotApproved, ErrorCodeMessageTooLarge,
		ErrorCodeVerifyUserNotEnrolled, ErrorCodeVerifyUserLockout, ErrorCodeNotPaired,
	}
	seen := make(map[int]bool, len(existing)+len(vaultErrorCodeTable))
	for _, c := range existing {
		seen[c] = true
	}
	for _, tc := range vaultErrorCodeTable {
		assert.False(t, seen[tc.code], "vault code %d (%s) collides", tc.code, tc.name)
		seen[tc.code] = true
	}
}

func TestVaultErrorCode_NotAVaultError(t *testing.T) {
	_, ok := VaultErrorCode(ErrKeyNotFound)
	assert.False(t, ok)
	_, ok = VaultErrorCode(nil)
	assert.False(t, ok)
	assert.ErrorIs(t, MapRPCError(&RPCError{Code: -32999}), ErrProtocolError)
}

// TestVaultErrorCode_EmbeddedVaultRefusal proves the phone side can encode a
// refusal of the vault it embeds: the vault refuses with its own typed
// errors (staticpw), and each must find its wire code, bare or wrapped.
func TestVaultErrorCode_EmbeddedVaultRefusal(t *testing.T) {
	cases := []struct {
		vault error
		code  int
	}{
		{staticpw.ErrVaultNotInitialized, ErrorCodeVaultNotInitialized},
		{staticpw.ErrVaultCredentialRejected, ErrorCodeVaultCredentialRejected},
		{staticpw.ErrVaultInvalidCredential, ErrorCodeVaultInvalidCredential},
		{staticpw.ErrVaultFactorNotFound, ErrorCodeVaultFactorNotFound},
		{staticpw.ErrVaultLastFactor, ErrorCodeVaultLastFactor},
		{staticpw.ErrVaultRecoveryFactor, ErrorCodeVaultRecoveryFactor},
		{staticpw.ErrVaultPasskeyExists, ErrorCodeVaultPasskeyExists},
		{staticpw.ErrVaultKeyExists, ErrorCodeVaultKeyExists},
		{staticpw.ErrVaultRelyingPartyMismatch, ErrorCodeVaultRelyingPartyMismatch},
		{staticpw.ErrVaultPasskeyUnavailable, ErrorCodeVaultPasskeyUnavailable},
		{staticpw.ErrStoreLocked, ErrorCodeVaultLocked},
	}
	for _, tc := range cases {
		t.Run(tc.vault.Error(), func(t *testing.T) {
			code, ok := VaultErrorCode(tc.vault)
			require.True(t, ok, "the vault's refusal has no wire code")
			assert.Equal(t, tc.code, code)

			code, ok = VaultErrorCode(fmt.Errorf("unlock: %w", tc.vault))
			require.True(t, ok, "a wrapped vault refusal keeps its code")
			assert.Equal(t, tc.code, code)

			// The code maps back to the sentinel the desktop matches.
			assert.ErrorIs(t, MapRPCError(&RPCError{Code: code}), vaultSentinel(t, code))
		})
	}
}

// vaultSentinel returns the pairingproto sentinel of a vault code.
func vaultSentinel(t *testing.T, code int) error {
	t.Helper()
	for _, tc := range vaultErrorCodeTable {
		if tc.code == code {
			return tc.sentinel
		}
	}
	t.Fatalf("no vault code %d", code)
	return nil
}
