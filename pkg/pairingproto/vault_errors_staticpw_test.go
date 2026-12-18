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

// TestVaultErrorCode_EmbeddedVaultErrors starts from the errors the phone's
// embedded staticpw vault returns, wrapped as a handler would wrap them, and
// checks each encodes to its own vault code rather than the generic one.
func TestVaultErrorCode_EmbeddedVaultErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code int
	}{
		{"not initialized", staticpw.ErrVaultNotInitialized, ErrorCodeVaultNotInitialized},
		{"credential rejected", staticpw.ErrVaultCredentialRejected, ErrorCodeVaultCredentialRejected},
		{"invalid credential", staticpw.ErrVaultInvalidCredential, ErrorCodeVaultInvalidCredential},
		{"factor not found", staticpw.ErrVaultFactorNotFound, ErrorCodeVaultFactorNotFound},
		{"last factor", staticpw.ErrVaultLastFactor, ErrorCodeVaultLastFactor},
		{"recovery factor", staticpw.ErrVaultRecoveryFactor, ErrorCodeVaultRecoveryFactor},
		{"passkey exists", staticpw.ErrVaultPasskeyExists, ErrorCodeVaultPasskeyExists},
		{"key exists", staticpw.ErrVaultKeyExists, ErrorCodeVaultKeyExists},
		{"relying party mismatch", staticpw.ErrVaultRelyingPartyMismatch, ErrorCodeVaultRelyingPartyMismatch},
		{"passkey unavailable", staticpw.ErrVaultPasskeyUnavailable, ErrorCodeVaultPasskeyUnavailable},
		{"store locked", staticpw.ErrStoreLocked, ErrorCodeVaultLocked},
	}
	require.Len(t, cases, len(vaultErrorCodeTable), "every vault code has an embedded-vault producer")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, ok := VaultErrorCode(fmt.Errorf("password vault: remove factor: %w", tc.err))
			require.True(t, ok, "the embedded vault's error keeps its vault code")
			assert.Equal(t, tc.code, code)

			// The code decodes back to the pairingproto sentinel.
			assert.ErrorIs(t, MapRPCError(&RPCError{Code: code}), vaultSentinel(t, code))
		})
	}
}

func vaultSentinel(t *testing.T, code int) error {
	t.Helper()
	for _, v := range vaultErrorCodeTable {
		if v.code == code {
			return v.sentinel
		}
	}
	t.Fatalf("no sentinel for code %d", code)
	return nil
}
