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

//go:build pkcs11 || awskms || gcpkms || azurekv || vault

package xkms_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var testCertStorage = storage.NewMemory()

// plaintext opens a secret value.
func plaintext(t *testing.T, secret *types.SecretValue) string {
	t.Helper()
	value, err := types.SecretValueBytes(t.Context(), secret)
	require.NoError(t, err)
	return string(value)
}
