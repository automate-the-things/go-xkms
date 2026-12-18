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

package pairingproto_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/staticpw"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// TestVaultErrorCode_InSDK proves an SDK caller that embeds the vault can
// encode the vault's own refusals to their wire codes: VaultErrorCode is
// re-exported and maps the vault's typed errors, wrapped or not, and the
// pairingproto sentinels to their vault codes, and nothing else.
func TestVaultErrorCode_InSDK(t *testing.T) {
	if !sdkDeclaredNames(t)["VaultErrorCode"] {
		t.Fatal("sdk/go/pairingproto does not declare VaultErrorCode")
	}

	cases := []struct {
		name string
		err  error
		code int
		ok   bool
	}{
		{"vault locked", staticpw.ErrStoreLocked, pairingproto.ErrorCodeVaultLocked, true},
		{"wrapped credential rejected", fmt.Errorf("unlock: %w", staticpw.ErrVaultCredentialRejected), pairingproto.ErrorCodeVaultCredentialRejected, true},
		{"last factor", staticpw.ErrVaultLastFactor, pairingproto.ErrorCodeVaultLastFactor, true},
		{"sdk sentinel", pairingproto.ErrVaultPasskeyExists, pairingproto.ErrorCodeVaultPasskeyExists, true},
		{"other error", errors.New("disk full"), 0, false},
		{"nil", nil, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, ok := pairingproto.VaultErrorCode(tc.err)
			if code != tc.code || ok != tc.ok {
				t.Errorf("VaultErrorCode(%v) = %d, %v; want %d, %v", tc.err, code, ok, tc.code, tc.ok)
			}
		})
	}
}
