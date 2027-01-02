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

//go:build vault

package xkms

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	SignEncodingCases = append(SignEncodingCases, SignEncodingCase{
		Backend: "vault",
		Provider: func(t *testing.T) types.KeyProvider {
			provider, err := newVaultKeyProvider(map[string]interface{}{
				"address": newTransitP256(t, SignEncodingKeyID), "token": testSecret(t, "test-token"), "mount_path": "transit",
			})
			require.NoError(t, err)
			return provider
		},
	})
}
