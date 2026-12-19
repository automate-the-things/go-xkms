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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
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

	wrapped, err := wrapRSAPKCS1v15(context.Background(), store, attrs, make([]byte, 32))
	require.NoError(t, err)
	assert.Len(t, wrapped, 128)

	_, err = wrapRSAOAEP(context.Background(), store, attrs, crypto.SHA256, nil, make([]byte, 32))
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
