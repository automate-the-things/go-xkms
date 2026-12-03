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

package xkms

import (
	"context"
	"crypto"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/signing/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestKeyUseAudit_FailedWriteLeavesNoCopiedKey checks that a copy whose
// audit event cannot be written leaves no destination key behind.
func TestKeyUseAudit_FailedWriteLeavesNoCopiedKey(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	storeSymmetricKey(t, svc, "copy-source")
	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: errors.New("audit chain unavailable")})

	_, err := svc.CopyKey(ctx, &transport.CopyKeyRequest{
		SourceBackend: "software", SourceKeyID: "copy-source", DestBackend: "software", DestKeyID: "copy-dest",
	})
	require.Error(t, err)

	_, err = svc.resolveKeyIn(ctx, "software", "", "copy-dest")
	assert.ErrorIs(t, err, ErrKeyNotFound, "a copy without an audit event left a destination key")
}

// TestKeyUseAudit_FailedWriteLeavesNoSavedSignature checks that a helper
// signature whose audit event cannot be written is not saved under its
// blob name.
func TestKeyUseAudit_FailedWriteLeavesNoSavedSignature(t *testing.T) {
	software, _ := setupExtendedService(t)
	attrs := &types.KeyAttributes{CN: "blob-audit-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)
	svc, err := Get()
	require.NoError(t, err)
	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: errors.New("audit chain unavailable")})

	sig, err := Sign(context.Background(), "software:::blob-audit-key", []byte("blob contents"), &SignOptions{
		Hash: crypto.SHA256, BlobCN: "unaudited-blob",
	})
	require.Error(t, err)
	assert.Empty(t, sig)

	_, _, err = software.SignerStore().GetSignature(&store.SignerOpts{KeyAttributes: attrs, BlobCN: "unaudited-blob"})
	var notFound *store.ErrSignatureNotFound
	assert.ErrorAs(t, err, &notFound, "a signature without an audit event was saved")
}

// TestKeyUseHelpers_CBCDecryptAfterRotationIsRefused checks that the
// Decrypt helper never tries unauthenticated CBC ciphertext against several
// versions: after a rotation leaves two versions enabled, the decrypt is
// refused with a typed error instead of decrypting under a guessed version.
func TestKeyUseHelpers_CBCDecryptAfterRotationIsRefused(t *testing.T) {
	ctx := context.Background()
	svc := setupDeriveService(t)
	genKey(t, svc, "", "helper-cbc", "aes-256-gcm", 0)
	sealed, err := Encrypt(ctx, "software:::helper-cbc", []byte("block cipher text"), &types.EncryptOptions{Mode: types.CipherModeCBCPad})
	require.NoError(t, err)
	rotate(t, svc, "", "helper-cbc")

	pt, err := Decrypt(ctx, "software:::helper-cbc", sealed, &types.DecryptOptions{Mode: types.CipherModeCBCPad})
	var required *keyversion.KeyVersionRequiredError
	require.ErrorAs(t, err, &required)
	assert.Empty(t, pt)
}

// TestKeyUseHelpers_EncryptChargesItsBytes checks that the Encrypt helper
// charges its plaintext against the key's byte allowance: a request beyond
// the remaining allowance is refused.
func TestKeyUseHelpers_EncryptChargesItsBytes(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	storeSymmetricKey(t, svc, "helper-bytes")
	_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "helper-bytes", MaxBytes: 16})
	require.NoError(t, err)

	_, err = Encrypt(ctx, "software:::helper-bytes", make([]byte, 10), nil)
	require.NoError(t, err)
	ct, err := Encrypt(ctx, "software:::helper-bytes", make([]byte, 10), nil)
	var limit *keypolicy.SafetyLimitError
	require.ErrorAs(t, err, &limit, "the second request exceeds the remaining byte allowance")
	assert.Nil(t, ct)
}
