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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/boundkey"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSigner_CurrentVersionAfterRotationElsewhere rotates a key through a
// second backend on the same service. The first one still remembers the old
// version; a caller that asks for the current one gets the new key.
func TestSigner_CurrentVersionAfterRotationElsewhere(t *testing.T) {
	first, _ := newRotationBackend(t, "shared-key")
	second, err := NewBackendWithClient(&Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, first.client)
	require.NoError(t, err)

	attrs := &types.KeyAttributes{CN: "shared-key", KeyAlgorithm: x509.RSA}
	plain := context.Background()
	current := boundkey.WithCurrent(plain)
	opens := func(ctx context.Context, wantPEM, msg string) {
		t.Helper()
		signer, err := first.Signer(ctx, attrs)
		require.NoError(t, err)
		block, _ := pem.Decode([]byte(wantPEM))
		require.NotNil(t, block)
		want, err := x509.ParsePKIXPublicKey(block.Bytes)
		require.NoError(t, err)
		assert.True(t, want.(*rsa.PublicKey).Equal(signer.Public()), msg)
	}

	opens(plain, rsaPubKeyPEMV1, "before the rotation")
	opens(current, rsaPubKeyPEMV1, "the current version before the rotation")

	require.NoError(t, second.RotateKey(plain, attrs))

	opens(current, rsaPubKeyPEMV2, "the current version is the one Cloud KMS holds")
	opens(plain, rsaPubKeyPEMV1, "every other caller keeps the remembered version")
}
