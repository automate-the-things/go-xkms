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

//go:build pkcs11

package seal

import (
	"context"
	"testing"
)

// The PKCS#11 sealed-root-key golden lives in package seal_test: the PKCS#11
// backend imports this package (through pkg/storage/hardware), so only the
// external test package can drive both. These give it the golden helpers.

// GoldenRootKeyStrategy is rootKeyStrategy for package seal_test.
type GoldenRootKeyStrategy interface {
	SealRootKey(ctx context.Context, rootKey []byte, creds Credentials) (*SealedRootKey, error)
	UnsealRootKey(ctx context.Context, sealed *SealedRootKey, creds Credentials) ([]byte, error)
}

// UpdateSealedRootKeyGolden reports whether the run regenerates goldens.
func UpdateSealedRootKeyGolden() bool { return *updateSealedBlobGolden }

// WriteSealedRootKeyGolden is writeSealedRootKeyGolden.
func WriteSealedRootKeyGolden(t *testing.T, path string, strategy GoldenRootKeyStrategy) {
	t.Helper()
	writeSealedRootKeyGolden(t, path, strategy)
}

// ReadSealedRootKeyGolden is readSealedRootKeyGolden.
func ReadSealedRootKeyGolden(t *testing.T, path string, id StrategyID, fields, metadata []string) *SealedRootKey {
	t.Helper()
	return readSealedRootKeyGolden(t, path, id, fields, metadata)
}

// RequireSealerWritesFields is requireSealerWritesFields.
func RequireSealerWritesFields(t *testing.T, strategy GoldenRootKeyStrategy, id StrategyID, fields, metadata []string) {
	t.Helper()
	requireSealerWritesFields(t, strategy, id, fields, metadata)
}

// RenamePayloadField is renamePayloadField.
func RenamePayloadField(t *testing.T, sealed *SealedRootKey, field, to string) *SealedRootKey {
	t.Helper()
	return renamePayloadField(t, sealed, field, to)
}

// RequireGoldenRootKey is requireGoldenRootKey.
func RequireGoldenRootKey(t *testing.T, strategy GoldenRootKeyStrategy, sealed *SealedRootKey) {
	t.Helper()
	requireGoldenRootKey(t, strategy, sealed)
}
