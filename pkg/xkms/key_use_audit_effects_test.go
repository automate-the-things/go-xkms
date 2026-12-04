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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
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

	_, err = svc.resolveKeyIn(ctx, "test", "software", "", "copy-dest")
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

// TestKeyUseHelpers_SignAndEncryptUseTheCurrentVersionAfterRotation checks
// that the Sign and Encrypt helpers keep working after a rotation that
// leaves the earlier version enabled, and use the current version.
func TestKeyUseHelpers_SignAndEncryptUseTheCurrentVersionAfterRotation(t *testing.T) {
	ctx := context.Background()
	svc := setupDeriveService(t)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	genKey(t, svc, "", "helper-rot-signer", "ecdsa", 0)
	genKey(t, svc, "", "helper-rot-aead", "aes-256-gcm", 0)
	rotate(t, svc, "", "helper-rot-signer")
	rotate(t, svc, "", "helper-rot-aead")

	_, err := Sign(ctx, "software:::helper-rot-signer", []byte("data"), nil)
	require.NoError(t, err)
	sealed, err := Encrypt(ctx, "software:::helper-rot-aead", []byte("secret"), nil)
	require.NoError(t, err)
	pt, err := Decrypt(ctx, "software:::helper-rot-aead", sealed, nil)
	require.NoError(t, err)
	assert.Equal(t, []byte("secret"), pt)

	signs := keyUseEvents(rec, "helper-rot-signer")
	require.NotEmpty(t, signs)
	assert.Equal(t, "2", signs[len(signs)-1].Details["version"])
	aead := keyUseEvents(rec, "helper-rot-aead")
	require.Len(t, aead, 2)
	assert.Equal(t, "2", aead[0].Details["version"], "the encrypt used the current version")
	assert.Equal(t, "2", aead[1].Details["version"], "the decrypt found the current version")
}

// TestKeyUseHelpers_ExportCopyVerifyWriteOneEvent checks that the
// simplified API's ExportKey, CopyKey and Verify pass through the key-use
// gate: each use writes one event naming its operation.
func TestKeyUseHelpers_ExportCopyVerifyWriteOneEvent(t *testing.T) {
	ctx := context.Background()
	svc := setupDeriveService(t)
	storeSymmetricKey(t, svc, "helper-export")
	storeSymmetricKey(t, svc, "helper-copy")
	genKey(t, svc, "", "helper-verify", "ecdsa", 0)
	sig, err := Sign(ctx, "software:::helper-verify", []byte("data"), nil)
	require.NoError(t, err)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	_, err = ExportKey(ctx, "software:::helper-export", backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	require.NoError(t, err)
	require.NoError(t, CopyKey(ctx, "software:::helper-copy", "software", &types.KeyAttributes{
		CN: "helper-copied", KeyType: backend.KEY_TYPE_SECRET, StoreType: backend.STORE_SW,
		SymmetricAlgorithm: types.SymmetricAES256GCM, Exportable: true,
	}))
	require.NoError(t, Verify(ctx, "software:::helper-verify", []byte("data"), sig, nil))

	for keyID, op := range map[string]keypolicy.Operation{
		"helper-export": keypolicy.OpExportKey,
		"helper-copy":   keypolicy.OpExportKey,
		"helper-verify": keypolicy.OpVerify,
	} {
		events := keyUseEvents(rec, keyID)
		require.Len(t, events, 1, keyID)
		assert.Equal(t, string(op), events[0].Details["operation"], keyID)
		assert.Equal(t, "1", events[0].Details["version"], keyID)
	}

	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: errors.New("audit chain unavailable")})
	_, err = ExportKey(ctx, "software:::helper-export", backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	assert.Error(t, err, "no export without an audit event")
	assert.Error(t, Verify(ctx, "software:::helper-verify", []byte("data"), sig, nil), "no verify without an audit event")
}

// TestKeyUseAudit_UnsealAndUnwrapRecordTheVersionUsed checks that an unseal
// and an unwrap that try each enabled version record the one that opened
// the blob, not the versions they might have tried.
func TestKeyUseAudit_UnsealAndUnwrapRecordTheVersionUsed(t *testing.T) {
	ctx := context.Background()
	svc := setupDeriveService(t)
	sealer := "seal-versions"
	genKey(t, svc, "", sealer, "rsa", 2048)
	kek := storeSymmetricKey(t, svc, "unwrap-versions")
	target := storeSymmetricKey(t, svc, "unwrap-target")
	sealed, err := svc.Seal(ctx, &transport.SealRequest{Backend: "software", KeyID: sealer, Data: []byte("sealed secret")})
	require.NoError(t, err)
	wrapped, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: kek, WrappingKeyBackend: "software", TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	require.NoError(t, err)
	rotate(t, svc, "", sealer)
	rotate(t, svc, "", kek)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	opened, err := svc.Unseal(ctx, &transport.UnsealRequest{
		Backend: "software", KeyID: sealer, Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, Tag: sealed.Tag,
		WrappedDEK: sealed.WrappedDEK, Metadata: sealed.Metadata,
	})
	require.NoError(t, err)
	assert.Equal(t, []byte("sealed secret"), opened.Plaintext)
	_, err = svc.UnwrapKeyByID(ctx, &transport.UnwrapKeyByIDRequest{
		WrappedKey: wrapped.WrappedKey, UnwrappingKeyID: kek, UnwrappingKeyBackend: "software", Algorithm: string(types.WrapAESKW),
		TargetKeyID: "unwrapped-versions", TargetKeyBackend: "software", TargetKeyType: "aes", TargetKeySize: 256,
	})
	require.NoError(t, err)

	for _, keyID := range []string{sealer, kek} {
		events := keyUseEvents(rec, keyID)
		require.Len(t, events, 1, keyID)
		assert.Equal(t, "1", events[0].Details["version"], "%s records the version that opened the blob", keyID)
	}
}

// TestKeyUseAudit_ECDHVersionDenialIsAudited checks that an ECDH derivation
// refused because the requested version is disabled writes a deny event.
func TestKeyUseAudit_ECDHVersionDenialIsAudited(t *testing.T) {
	ctx := context.Background()
	svc := setupDeriveService(t)
	genKey(t, svc, "", "ecdh-versions", "ecdsa", 0)
	rotate(t, svc, "", "ecdh-versions")
	_, err := svc.DisableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "ecdh-versions", Version: 1})
	require.NoError(t, err)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	peer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&peer.PublicKey)
	require.NoError(t, err)

	alice := auth.WithIdentity(ctx, &auth.Identity{Subject: "alice"})
	_, err = svc.DeriveKeyECDH(alice, &transport.DeriveKeyECDHRequest{Backend: "software", KeyID: "ecdh-versions", PeerPublicKey: der, KeyVersion: 1})
	var unavailable *keyversion.VersionUnavailableError
	require.ErrorAs(t, err, &unavailable)

	events := keyUseEvents(rec, "ecdh-versions")
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonVersionUnavailable, events[0].Details["reason"])
	assert.Equal(t, string(keypolicy.OpDeriveKey), events[0].Details["operation"])
	assert.Equal(t, "1", events[0].Details["version"])
}

// TestKeyUseAudit_MissingVersionIsADenialWithoutCharge checks that a
// verify, a decrypt and a derivation naming a version the key never had are
// audited as version denials and charge nothing against an AEAD key's
// operation allowance: the one operation allowed still succeeds afterwards.
func TestKeyUseAudit_MissingVersionIsADenialWithoutCharge(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	genKey(t, svc, "", "missing-verify", "ecdsa", 0)
	storeSymmetricKey(t, svc, "missing-decrypt")
	storeSymmetricKey(t, svc, "missing-derive")
	sig, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "missing-verify", Data: []byte("d")})
	require.NoError(t, err)
	enc, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "missing-decrypt", Plaintext: []byte("secret")})
	require.NoError(t, err)
	// Usage limits apply to symmetric AEAD keys only.
	for _, keyID := range []string{"missing-decrypt", "missing-derive"} {
		_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: keyID, MaxOperations: 1})
		require.NoError(t, err)
	}
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	verify := func(version uint32) error {
		_, err := svc.Verify(ctx, &transport.VerifyRequest{Backend: "software", KeyID: "missing-verify", Data: []byte("d"), Signature: sig.Signature, KeyVersion: version})
		return err
	}
	decrypt := func(version uint32) error {
		_, err := svc.Decrypt(ctx, &transport.DecryptRequest{
			Backend: "software", KeyID: "missing-decrypt", Ciphertext: enc.Ciphertext, Nonce: enc.Nonce, Tag: enc.Tag, GCMNonceMode: enc.GCMNonceMode, KeyVersion: version,
		})
		return err
	}
	derive := func(version uint32) error {
		_, err := svc.DeriveKey(ctx, &transport.DeriveKeyRequest{
			Backend: "software", KeyID: "missing-derive", Algorithm: "hkdf", Hash: "SHA-256", KeyLength: 32, Info: []byte("ctx"), KeyVersion: version,
		})
		return err
	}
	for keyID, use := range map[string]func(uint32) error{"missing-verify": verify, "missing-decrypt": decrypt, "missing-derive": derive} {
		var notFound *keyversion.VersionNotFoundError
		require.ErrorAs(t, use(9), &notFound, keyID)
		events := keyUseEvents(rec, keyID)
		require.Len(t, events, 1, keyID)
		assert.Equal(t, audit.OutcomeDeny, events[0].Outcome, keyID)
		assert.Equal(t, KeyUseReasonVersionUnavailable, events[0].Details["reason"], keyID)

		require.NoError(t, use(0), "%s: the refused version charged the key's allowance", keyID)
	}
}
