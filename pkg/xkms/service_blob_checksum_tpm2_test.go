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

//go:build tpm_simulator

package xkms

import (
	"context"
	"crypto"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestVerifyWithIntegrityCheck_TPM2 checks the stored blob checksum with a
// signing key held in a TPM: Sign records the checksum under the blob name,
// Verify with the integrity check accepts the signed blob, and refuses other
// data under that name even when the same key signed it. The simulator is one
// per process, so this test must not run in parallel.
func TestVerifyWithIntegrityCheck_TPM2(t *testing.T) {
	setupRealTPM2KID(t)
	ctx := context.Background()

	b, err := GetBackend("tpm2")
	require.NoError(t, err)
	_, err = b.GenerateRSA(ctx, &types.KeyAttributes{
		CN:            "tpm2-blob-key",
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreTPM2,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	})
	require.NoError(t, err)

	const kid = "tpm2:signing:rsa:tpm2-blob-key"
	integrityOpts := func() *types.VerifyOpts {
		return &types.VerifyOpts{Hash: crypto.SHA256, BlobCN: "release-notes", IntegrityCheck: true}
	}

	original := []byte("the real blob")
	signature, err := Sign(ctx, kid, original, &SignOptions{Hash: crypto.SHA256, BlobCN: "release-notes"})
	require.NoError(t, err)
	require.NoError(t, Verify(ctx, kid, original, signature, integrityOpts()))

	// The same key signs the changed data without a blob name, so its
	// signature is valid and only the stored checksum can refuse it.
	changed := []byte("a changed blob")
	changedSignature, err := Sign(ctx, kid, changed, &SignOptions{Hash: crypto.SHA256})
	require.NoError(t, err)
	require.NoError(t, Verify(ctx, kid, changed, changedSignature, &types.VerifyOpts{Hash: crypto.SHA256}),
		"the signature over the changed data is itself valid")
	assert.ErrorIs(t, Verify(ctx, kid, changed, changedSignature, integrityOpts()), types.ErrIntegrityCheckFailed)

	// The original record is untouched by the second signature.
	assert.NoError(t, Verify(ctx, kid, original, signature, integrityOpts()))
}
