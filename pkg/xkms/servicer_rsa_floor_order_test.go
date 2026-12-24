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
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestCopyKeyAppliesExportPolicyBeforeMeasuringSource proves CopyKey refuses
// a copy the source's export policy denies before it reads the source key to
// measure it: the caller gets the policy denial, not the size refusal that
// reading the key would produce.
func TestCopyKeyAppliesExportPolicyBeforeMeasuringSource(t *testing.T) {
	svc, dstKP := copyRSASource(t, publicOnlySigner{pub: rsaPublicOfBits(1024)}, types.RSAKeySize2048)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	ctx := context.Background()
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{
		Backend: "pkcs11", KeyID: "rsa-key",
		Policy: &transport.KeyPolicy{AllowedOperations: []transport.KeyUsage{transport.KeyUsageSign}},
	})
	require.NoError(t, err)

	_, err = svc.CopyKey(ctx, copyRSAKeyRequest())
	var denied *keypolicy.PolicyDeniedError
	require.ErrorAs(t, err, &denied, "unexpected error: %v", err)
	var sizeErr *types.RSAKeySizeError
	assert.False(t, errors.As(err, &sizeErr), "the source key must not be read before the policy admits the export")
	assert.Empty(t, dstKP.importedKeys)
}

// TestWrapKeyByIDRSASizeRefusalChargesNoUse proves an RSA-OAEP wrap refused
// for its wrapping key's size charges no use of the target key: a target
// with one use left can still be wrapped by a corrected request.
func TestWrapKeyByIDRSASizeRefusalChargesNoUse(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	provider, err := factory(map[string]interface{}{"key_dir": "memory"})
	require.NoError(t, err)
	sw, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)

	weak := newMockKeyStore("pkcs11")
	weakAttrs := &types.KeyAttributes{CN: "weak-kek", KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 1024}}
	weak.keys[weakAttrs.CN] = publicOnlySigner{pub: rsaPublicOfBits(1024)}
	weak.keyAttrs[weakAttrs.CN] = weakAttrs

	require.NoError(t, Initialize(&ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]Backend{"software": sw, "pkcs11": weak},
		DefaultBackend: "software",
	}))
	svc, err := Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)

	ctx := context.Background()
	target := storeSymmetricKey(t, svc, "target")
	kek := storeSymmetricKey(t, svc, "kek")
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: target, Policy: &transport.KeyPolicy{MaxUsageCount: 1}})
	require.NoError(t, err)

	_, err = svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: weakAttrs.CN, WrappingKeyBackend: "pkcs11",
		TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapRSAOAEPSHA256),
	})
	requireRSASizeRefusal(t, err, 1024)

	_, err = svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: kek, WrappingKeyBackend: "software",
		TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	require.NoError(t, err, "the refused RSA wrap must not have used the target's last permitted use")
}

// TestWrapRSAPKCS1v15KeepsItsWrappingKeyRule proves the RSA size range is
// applied to RSA-OAEP wrapping only: the legacy PKCS#1 v1.5 wrap, reachable
// only with crypto.allow_legacy_key_wrap, accepts the wrapping keys it
// accepted before.
func TestWrapRSAPKCS1v15KeepsItsWrappingKeyRule(t *testing.T) {
	store := newMockKeyStore("pkcs11")
	attrs := &types.KeyAttributes{CN: "kek", KeyAlgorithm: x509.RSA}
	store.keys[attrs.CN] = publicOnlySigner{pub: rsaPublicOfBits(1024)}

	// The legacy mechanism is refused outright where the Go cryptographic
	// module forbids it (GODEBUG=fips140=only), so its success is asserted
	// only where it is enabled; the RSA-OAEP refusal below holds everywhere.
	if allowLegacyWrap(t) {
		wrapped, err := wrapRSAPKCS1v15(context.Background(), store, attrs, make([]byte, 32))
		require.NoError(t, err)
		assert.Len(t, wrapped, 128)
	}

	_, err := wrapRSAOAEP(context.Background(), store, attrs, crypto.SHA256, nil, make([]byte, 32))
	requireRSASizeRefusal(t, err, 1024)
}

// TestImportKeyReportsMalformedTPMDuplicateAsValidation proves a TPM import
// refused for its blob's attributes -- a declared RSA size that disagrees
// with the modulus -- reaches the transports as a validation error, not an
// internal fault.
func TestImportKeyReportsMalformedTPMDuplicateAsValidation(t *testing.T) {
	svc, dstKP := copyRSASource(t, publicOnlySigner{pub: rsaPublicOfBits(2048)}, 0)
	dstKP.importErr = fmt.Errorf("%w: duplicated RSA object declares 2048 bits but its modulus is 3072 bits", tpm2backend.ErrInvalidKeyAttributes)

	_, err := svc.ImportKey(context.Background(), &transport.ImportKeyRequest{
		Backend:            "software",
		KeyID:              "imported",
		KeyType:            "aes",
		AESKeySize:         256,
		WrappedKeyMaterial: []byte{0x01},
		Algorithm:          string(types.WrapRSAAESKWSHA256),
	})
	var validation *ErrValidation
	require.ErrorAs(t, err, &validation, "unexpected error: %v", err)
	assert.ErrorIs(t, err, ErrInvalidKeyAttributes)
	assert.Contains(t, err.Error(), "declares 2048 bits")
}

// getKeyCountingStore is a mock backend that counts the key reads it serves.
type getKeyCountingStore struct {
	*mockKeyStore
	reads int
}

func (s *getKeyCountingStore) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	s.reads++
	return s.mockKeyStore.GetKey(ctx, attrs)
}

// TestWrapKeyByIDAppliesWrapPolicyBeforeReadingWrappingKey proves an RSA-OAEP
// wrap the wrapping key's policy denies is refused before the wrapping key is
// read: the caller gets the policy denial, never the key's size or type.
func TestWrapKeyByIDAppliesWrapPolicyBeforeReadingWrappingKey(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	provider, err := factory(map[string]interface{}{"key_dir": "memory"})
	require.NoError(t, err)
	sw, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)

	weak := &getKeyCountingStore{mockKeyStore: newMockKeyStore("pkcs11")}
	weakAttrs := &types.KeyAttributes{CN: "weak-kek", KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 1024}}
	weak.keys[weakAttrs.CN] = publicOnlySigner{pub: rsaPublicOfBits(1024)}
	weak.keyAttrs[weakAttrs.CN] = weakAttrs

	require.NoError(t, Initialize(&ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]Backend{"software": sw, "pkcs11": weak},
		DefaultBackend: "software",
	}))
	svc, err := Get()
	require.NoError(t, err)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)

	ctx := context.Background()
	target := storeSymmetricKey(t, svc, "target")
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{
		Backend: "pkcs11", KeyID: weakAttrs.CN,
		Policy: &transport.KeyPolicy{AllowedOperations: []transport.KeyUsage{transport.KeyUsageSign}},
	})
	require.NoError(t, err)
	weak.reads = 0

	_, err = svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: weakAttrs.CN, WrappingKeyBackend: "pkcs11",
		TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapRSAOAEPSHA256),
	})
	var denied *keypolicy.PolicyDeniedError
	require.ErrorAs(t, err, &denied, "unexpected error: %v", err)
	assert.Zero(t, weak.reads, "the wrapping key must not be read before its policy admits the wrap")
}

// TestCopyKeySizeRefusalChargesNoSourceUse proves a copy refused for its
// source's RSA size spends none of the source's usage allowance: a source
// with one use left is refused for its size again, not for its limit.
func TestCopyKeySizeRefusalChargesNoSourceUse(t *testing.T) {
	svc, dstKP := copyRSASource(t, publicOnlySigner{pub: rsaPublicOfBits(1024)}, types.RSAKeySize2048)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	ctx := context.Background()
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{
		Backend: "pkcs11", KeyID: "rsa-key", Policy: &transport.KeyPolicy{MaxUsageCount: 1},
	})
	require.NoError(t, err)

	_, err = svc.CopyKey(ctx, copyRSAKeyRequest())
	requireRSASizeRefusal(t, err, 1024)
	_, err = svc.CopyKey(ctx, copyRSAKeyRequest())
	requireRSASizeRefusal(t, err, 1024)
	assert.Empty(t, dstKP.importedKeys)
}

// rotateOnFirstRead is a backend that rotates one key the first time it is
// read, standing in for a rotation that lands between WrapKeyByID's checks.
type rotateOnFirstRead struct {
	Backend
	rotate func()
	fired  bool
}

func (b *rotateOnFirstRead) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if !b.fired {
		b.fired = true
		b.rotate()
	}
	return b.Backend.GetKey(ctx, attrs)
}

// TestWrapKeyByIDFollowsWrappingKeyRotation proves an RSA-OAEP wrap whose
// wrapping key rotates after the size check still produces a wrap, under the
// admitted version, rather than spending the target's last use and failing.
func TestWrapKeyByIDFollowsWrappingKeyRotation(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	newSoftware := func() Backend {
		provider, err := factory(map[string]interface{}{"key_dir": "memory"})
		require.NoError(t, err)
		b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
		require.NoError(t, err)
		return b
	}
	kekStore := &rotateOnFirstRead{Backend: newSoftware(), fired: true}
	require.NoError(t, Initialize(&ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]Backend{"software": newSoftware(), "kekstore": kekStore},
		DefaultBackend: "software",
	}))
	svc, err := Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)

	ctx := context.Background()
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: "kekstore", KeyID: "kek", KeyType: "encryption", Algorithm: "rsa", KeySize: types.RSAKeySize2048,
	})
	require.NoError(t, err)
	target := storeSymmetricKey(t, svc, "target")
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: target, Policy: &transport.KeyPolicy{MaxUsageCount: 1}})
	require.NoError(t, err)

	kekStore.rotate = func() {
		_, rotErr := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "kekstore", KeyID: "kek"})
		require.NoError(t, rotErr)
	}
	kekStore.fired = false

	resp, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: "kek", WrappingKeyBackend: "kekstore",
		TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapRSAOAEPSHA256),
	})
	require.NoError(t, err, "a rotation between the checks must not cost the target's last use without a wrap")
	assert.True(t, kekStore.fired)
	assert.Equal(t, uint32(2), resp.WrappingKeyVersion, "the wrap uses the version admitted")
	assert.NotEmpty(t, resp.WrappedKey)
}

// TestWrapKeyByIDExportsTargetVersionAdmitted proves a target that rotates
// while the wrapping key is checked is wrapped at the version its export
// admission charged -- the current one -- and not at the version read
// before the rotation.
func TestWrapKeyByIDExportsTargetVersionAdmitted(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	newSoftware := func() Backend {
		provider, err := factory(map[string]interface{}{"key_dir": "memory"})
		require.NoError(t, err)
		b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
		require.NoError(t, err)
		return b
	}
	kekStore := &rotateOnFirstRead{Backend: newSoftware(), fired: true}
	require.NoError(t, Initialize(&ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]Backend{"software": newSoftware(), "kekstore": kekStore},
		DefaultBackend: "software",
	}))
	svc, err := Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)

	ctx := context.Background()
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: "kekstore", KeyID: "kek", KeyType: "encryption", Algorithm: "rsa", KeySize: types.RSAKeySize2048,
	})
	require.NoError(t, err)
	target := storeSymmetricKey(t, svc, "target")
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: target, Policy: &transport.KeyPolicy{MaxUsageCount: 10}})
	require.NoError(t, err)

	kekStore.rotate = func() {
		_, rotErr := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: target})
		require.NoError(t, rotErr)
	}
	kekStore.fired = false

	resp, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: "kek", WrappingKeyBackend: "kekstore",
		TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapRSAOAEPSHA256),
	})
	require.NoError(t, err)
	require.True(t, kekStore.fired, "the target must rotate during the wrap")

	_, err = svc.UnwrapKeyByID(ctx, &transport.UnwrapKeyByIDRequest{
		WrappedKey: resp.WrappedKey, UnwrappingKeyID: "kek", UnwrappingKeyBackend: "kekstore",
		Algorithm: string(types.WrapRSAOAEPSHA256), TargetKeyID: "recovered", TargetKeyBackend: "software",
		TargetKeyType: "aes", TargetKeySize: 256, TargetExportable: true,
	})
	require.NoError(t, err)
	recovered, err := svc.ExportKeyMaterial(ctx, &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: "recovered"})
	require.NoError(t, err)
	current, err := svc.ExportKeyMaterial(ctx, &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: target})
	require.NoError(t, err)
	assert.Equal(t, current.KeyMaterial, recovered.KeyMaterial, "the wrap must carry the target version admitted")
}

// TestWrapKeyByIDPrecheckJudgesRotatedWrappingKey proves the wrap policy
// precheck judges a wrapping key the way its admission will: a key whose
// overdue schedule was met by a rotation the record has not yet reconciled
// is wrapped with, not refused as overdue.
func TestWrapKeyByIDPrecheckJudgesRotatedWrappingKey(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	provider, err := factory(map[string]interface{}{"key_dir": "memory"})
	require.NoError(t, err)
	b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, Initialize(&ServiceConfig{KeyUseAudit: audittest.Discard{}, Backends: map[string]Backend{"software": b}, DefaultBackend: "software"}))
	svc, err := Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)

	ctx := context.Background()
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "kek", KeyType: "encryption", Algorithm: "rsa", KeySize: types.RSAKeySize2048,
	})
	require.NoError(t, err)
	target := storeSymmetricKey(t, svc, "target")
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: "kek", Policy: &transport.KeyPolicy{RotationRequired: true}})
	require.NoError(t, err)
	_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "kek"})
	require.NoError(t, err)

	// The record still counts version 1 and holds the deadline the
	// rotation met: the state the meter reconciles on the next use.
	rec, found, err := store.Load(ctx, "", "software", "kek")
	require.NoError(t, err)
	require.True(t, found)
	stale := rec.Clone()
	stale.Usage.Version = 1
	stale.Rotation = &keypolicy.Rotation{Enabled: true, IntervalSeconds: 3600, NextRotation: time.Now().Unix() - 60}
	swapped, err := store.CompareAndPut(ctx, "", rec, stale)
	require.NoError(t, err)
	require.True(t, swapped)

	resp, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: "kek", WrappingKeyBackend: "software",
		TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapRSAOAEPSHA256),
	})
	require.NoError(t, err, "a wrapping key already rotated must not be refused as overdue")
	assert.Equal(t, uint32(2), resp.WrappingKeyVersion)
}

// TestUnwrapKeyReportsMalformedTPMDuplicateAsValidation proves UnwrapKey maps
// a TPM duplicate refused for its attributes as ImportKey does: a validation
// error, not an internal fault.
func TestUnwrapKeyReportsMalformedTPMDuplicateAsValidation(t *testing.T) {
	svc, dstKP := copyRSASource(t, publicOnlySigner{pub: rsaPublicOfBits(2048)}, 0)
	dstKP.unwrapErr = fmt.Errorf("%w: duplicated RSA object declares 2048 bits but its modulus is 3072 bits", tpm2backend.ErrInvalidKeyAttributes)

	_, err := svc.UnwrapKey(context.Background(), &transport.UnwrapKeyRequest{
		Backend:            "software",
		WrappedKeyMaterial: []byte{0x01},
		Algorithm:          string(types.WrapRSAAESKWSHA256),
	})
	var validation *ErrValidation
	require.ErrorAs(t, err, &validation, "unexpected error: %v", err)
	assert.ErrorIs(t, err, ErrInvalidKeyAttributes)
	assert.Contains(t, err.Error(), "declares 2048 bits")
}
