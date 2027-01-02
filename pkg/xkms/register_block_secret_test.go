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

//go:build pkcs11 || awskms || azurekv || vault

package xkms_test

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestBuiltinFactories_PlainStringSecretRefused proves that no factory takes a
// secret setting as a plain string, and that the refusal names the setting and
// not the value.
func TestBuiltinFactories_PlainStringSecretRefused(t *testing.T) {
	const plain = "in-the-clear-7391"
	tested := 0
	for _, tc := range blockCases {
		for _, key := range tc.secrets {
			tested++
			t.Run(string(tc.backend)+"/"+key, func(t *testing.T) {
				_, settings := tc.decodeBlock(t, tc.doc)
				maps.Copy(settings, tc.host)
				settings[key] = plain
				factory, err := xkms.RequireBackend(tc.backend)
				require.NoError(t, err)
				provider, err := factory(settings)
				require.ErrorIs(t, err, xkms.ErrInvalidBackendConfigValue)
				require.ErrorContains(t, err, string(tc.backend)+": "+key+" must be a *types.SecretValue, got string")
				require.NotContains(t, err.Error(), plain)
				require.True(t, provider == nil, "the factory must return a nil KeyProvider, got %#v", provider)
			})
		}
	}
	require.NotZero(t, tested)
}
