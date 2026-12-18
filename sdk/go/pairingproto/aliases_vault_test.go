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

package pairingproto_test

import (
	"testing"

	pkg "github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// TestVaultErrorReExports pins that the SDK carries each password-vault
// error code, its sentinel and the code lookup, as the same values
// pkg/pairingproto returns.
func TestVaultErrorReExports(t *testing.T) {
	cases := []struct {
		name    string
		sdkCode int
		pkgCode int
		sdkErr  error
		pkgErr  error
	}{
		{"VaultNotInitialized", pairingproto.ErrorCodeVaultNotInitialized, pkg.ErrorCodeVaultNotInitialized, pairingproto.ErrVaultNotInitialized, pkg.ErrVaultNotInitialized},
		{"VaultCredentialRejected", pairingproto.ErrorCodeVaultCredentialRejected, pkg.ErrorCodeVaultCredentialRejected, pairingproto.ErrVaultCredentialRejected, pkg.ErrVaultCredentialRejected},
		{"VaultInvalidCredential", pairingproto.ErrorCodeVaultInvalidCredential, pkg.ErrorCodeVaultInvalidCredential, pairingproto.ErrVaultInvalidCredential, pkg.ErrVaultInvalidCredential},
		{"VaultFactorNotFound", pairingproto.ErrorCodeVaultFactorNotFound, pkg.ErrorCodeVaultFactorNotFound, pairingproto.ErrVaultFactorNotFound, pkg.ErrVaultFactorNotFound},
		{"VaultLastFactor", pairingproto.ErrorCodeVaultLastFactor, pkg.ErrorCodeVaultLastFactor, pairingproto.ErrVaultLastFactor, pkg.ErrVaultLastFactor},
		{"VaultRecoveryFactor", pairingproto.ErrorCodeVaultRecoveryFactor, pkg.ErrorCodeVaultRecoveryFactor, pairingproto.ErrVaultRecoveryFactor, pkg.ErrVaultRecoveryFactor},
		{"VaultPasskeyExists", pairingproto.ErrorCodeVaultPasskeyExists, pkg.ErrorCodeVaultPasskeyExists, pairingproto.ErrVaultPasskeyExists, pkg.ErrVaultPasskeyExists},
		{"VaultKeyExists", pairingproto.ErrorCodeVaultKeyExists, pkg.ErrorCodeVaultKeyExists, pairingproto.ErrVaultKeyExists, pkg.ErrVaultKeyExists},
		{"VaultRelyingPartyMismatch", pairingproto.ErrorCodeVaultRelyingPartyMismatch, pkg.ErrorCodeVaultRelyingPartyMismatch, pairingproto.ErrVaultRelyingPartyMismatch, pkg.ErrVaultRelyingPartyMismatch},
		{"VaultPasskeyUnavailable", pairingproto.ErrorCodeVaultPasskeyUnavailable, pkg.ErrorCodeVaultPasskeyUnavailable, pairingproto.ErrVaultPasskeyUnavailable, pkg.ErrVaultPasskeyUnavailable},
		{"VaultLocked", pairingproto.ErrorCodeVaultLocked, pkg.ErrorCodeVaultLocked, pairingproto.ErrVaultLocked, pkg.ErrVaultLocked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.sdkCode != tc.pkgCode {
				t.Errorf("pairingproto.ErrorCode%s = %d, want %d", tc.name, tc.sdkCode, tc.pkgCode)
			}
			if tc.sdkErr != tc.pkgErr {
				t.Errorf("pairingproto.Err%s is not pkg.Err%s", tc.name, tc.name)
			}
			code, ok := pairingproto.VaultErrorCode(tc.pkgErr)
			if !ok || code != tc.pkgCode {
				t.Errorf("VaultErrorCode(pkg.Err%s) = %d, %v; want %d, true", tc.name, code, ok, tc.pkgCode)
			}
		})
	}
}
