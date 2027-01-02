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

package pkcs11

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/devicepolicykey"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage/hardware"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// listedAttrsByCN finds the entry for cn in a ListKeys result, failing the
// test if it is absent.
func listedAttrsByCN(t *testing.T, listed []*types.KeyAttributes, cn string) *types.KeyAttributes {
	t.Helper()
	for _, ka := range listed {
		if ka.CN == cn {
			return ka
		}
	}
	t.Fatalf("ListKeys did not report %q", cn)
	return nil
}

// TestListKeys_ReportsImportedKeyExportablePolicy is the success case for
// go-xkms#932: ListKeys must read CKA_EXTRACTABLE and CKA_SENSITIVE off the
// token itself, the same source buildImportKeyTemplate wrote them to
// (pkcs11_importexport.go), rather than reporting the KeyAttributes zero
// value for every enumerated key.
//
// Before this fix ListKeys never populated Exportable or Sensitive at all, so
// every key -- imported exportable or not -- read back as Exportable=false,
// Sensitive=false. findKeyAttrs and loadStoredKeyAttrs (pkg/xkms) consume
// exactly this return value, so the defect meant ExportKey, RotateKey and
// CopyKey by CN or kid always refused an imported key that was in fact
// exportable, and never flagged one that was Sensitive.
//
// The keys here are ECDSA P-256: a P-256 PKCS8 private key is small enough to
// wrap directly under this backend's 4096-bit RSA-OAEP wrapping key (the same
// direct-OAEP path ExportKey uses), unlike an RSA private key, whose PKCS8
// encoding is too large for a single OAEP operation and needs the hybrid
// envelope this backend's ExportKey does not implement for private keys.
func TestListKeys_ReportsImportedKeyExportablePolicy(t *testing.T) {
	b := newProvisionedBackend(t, "list-keys-exportable")
	ctx := context.Background()

	cases := []struct {
		cn         string
		exportable bool
	}{
		{cn: "list-exportable-ec", exportable: true},
		{cn: "list-sealed-ec", exportable: false},
	}

	for _, tc := range cases {
		attrs := &types.KeyAttributes{
			CN:            tc.cn,
			KeyType:       backend.KEY_TYPE_TLS,
			KeyAlgorithm:  x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
			StoreType:     backend.STORE_PKCS11,
			Exportable:    tc.exportable,
		}

		original, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err, "generating source material for %s", tc.cn)
		pkcs8, err := x509.MarshalPKCS8PrivateKey(original)
		require.NoError(t, err)

		params, err := b.GetImportParameters(ctx, attrs, tokenHybridAlgorithm)
		require.NoError(t, err)
		wrapped := wrapAsKeyOwner(t, b, pkcs8, params)
		require.NoError(t, b.ImportKey(ctx, attrs, wrapped))
	}

	listed, err := b.ListKeys(ctx)
	require.NoError(t, err)

	for _, tc := range cases {
		t.Run(tc.cn, func(t *testing.T) {
			ka := listedAttrsByCN(t, listed, tc.cn)
			assert.Equal(t, tc.exportable, ka.Exportable,
				"ListKeys must report the CKA_EXTRACTABLE value buildImportKeyTemplate wrote")
			assert.True(t, ka.Sensitive,
				"an imported private key is unconditionally CKA_SENSITIVE")

			// This backend's ExportKey wraps a private key directly under
			// CKM_RSA_PKCS_OAEP with no hybrid fallback (unlike ImportKey), and
			// SoftHSM2 answers CKR_KEY_NOT_WRAPPABLE for any private-key
			// C_WrapKey regardless of size -- a pre-existing limitation of
			// what ExportKey implements, not something go-xkms#932 changes.
			// The property this test verifies is where a failure comes from:
			// an Exportable=true key must never be refused by the Exportable
			// policy check itself, only (if at all) by the token's own
			// wrapping mechanism.
			_, err := b.ExportKey(ctx, ka, tokenOAEPAlgorithm)
			if tc.exportable {
				assert.NotErrorIs(t, err, backend.ErrKeyNotExportable,
					"a key ListKeys reports as Exportable must clear the policy check")
			} else {
				assert.ErrorIs(t, err, backend.ErrKeyNotExportable,
					"a key ListKeys reports as sealed must be refused by policy")
			}
		})
	}
}

// TestListKeys_GeneratedKeyReportsSealedRegardlessOfRequestedExportable is the
// error-path counterpart: a key pair generated on the token is always written
// CKA_EXTRACTABLE=CK_FALSE (generatedKeyExtractable, signer_rsa.go), because
// the generate entry points take no exportability policy from the caller.
// ListKeys must report that truthfully as Exportable=false even though the
// caller's attrs asked for Exportable=true -- it must never echo the
// caller's request back as though the token had honoured it.
func TestListKeys_GeneratedKeyReportsSealedRegardlessOfRequestedExportable(t *testing.T) {
	b := newProvisionedBackend(t, "list-keys-generated-sealed")
	ctx := context.Background()

	attrs := &types.KeyAttributes{
		CN:            "list-generated-rsa",
		KeyType:       backend.KEY_TYPE_TLS,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
		StoreType:     backend.STORE_PKCS11,
		Exportable:    true,
	}

	_, err := b.GenerateRSA(attrs)
	require.NoError(t, err)

	listed, err := b.ListKeys(ctx)
	require.NoError(t, err)

	ka := listedAttrsByCN(t, listed, attrs.CN)
	assert.False(t, ka.Exportable,
		"a generated key is sealed in the token; ListKeys must not echo the caller's request")
	assert.True(t, ka.Sensitive)

	_, err = b.ExportKey(ctx, ka, tokenOAEPAlgorithm)
	assert.ErrorIs(t, err, backend.ErrKeyNotExportable,
		"the round-tripped attributes must refuse export exactly as the token does")
}

// TestListKeys_ListsSecretKeys proves an AES key generated on the token is
// listed beside the private keys, under attributes that find it again.
func TestListKeys_ListsSecretKeys(t *testing.T) {
	b := newProvisionedBackend(t, "list-keys-secret")
	ctx := context.Background()

	_, err := b.GenerateRSA(&types.KeyAttributes{
		CN:            "list-beside-rsa",
		KeyType:       backend.KEY_TYPE_TLS,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
		StoreType:     backend.STORE_PKCS11,
	})
	require.NoError(t, err)

	algorithms := map[int]types.SymmetricAlgorithm{
		128: types.SymmetricAES128GCM,
		192: types.SymmetricAES192GCM,
		256: types.SymmetricAES256GCM,
	}
	for bits, algorithm := range algorithms {
		_, err := b.GenerateSecretKey(&types.KeyAttributes{
			CN:                 string(algorithm) + ".v1",
			KeyType:            types.KeyTypeSecret,
			SymmetricAlgorithm: algorithm,
			StoreType:          backend.STORE_PKCS11,
		}, bits)
		require.NoError(t, err)
	}

	listed, err := b.ListKeys(ctx)
	require.NoError(t, err)
	require.Len(t, listed, 1+len(algorithms))
	assert.Equal(t, x509.RSA, listedAttrsByCN(t, listed, "list-beside-rsa").KeyAlgorithm)

	for _, algorithm := range algorithms {
		ka := listedAttrsByCN(t, listed, string(algorithm)+".v1")
		assert.Equal(t, algorithm, ka.SymmetricAlgorithm)
		assert.Equal(t, types.KeyTypeSecret, ka.KeyType)
		assert.True(t, ka.Sensitive)
		assert.False(t, ka.Exportable)

		handle, err := b.FindSecretKey(ka)
		require.NoError(t, err, "the listed attributes must address the key")
		assert.NotZero(t, handle)
	}
}

// TestListKeys_ListsTenantSecretKeys proves the secret keys that several
// tenants hold under one name are listed one by one, each with its tenant and
// under attributes that find that tenant's key.
func TestListKeys_ListsTenantSecretKeys(t *testing.T) {
	b := newProvisionedBackend(t, "list-keys-tenant-secret")

	generated := make(map[string]pkcs11.ObjectHandle)
	for _, tenant := range []string{"", "tenant-a", "tenant-b"} {
		attrs := secretKeyAttrs(devicepolicykey.KeyCN)
		attrs.TenantID = tenant
		handle, err := b.GenerateSecretKey(attrs, 256)
		require.NoError(t, err)
		generated[tenant] = handle
	}

	listed, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	require.Len(t, listed, len(generated))
	for _, ka := range listed {
		assert.Equal(t, devicepolicykey.KeyCN, ka.CN)
		assert.Equal(t, types.KeyTypeSecret, ka.KeyType)
		assert.Equal(t, types.SymmetricAES256GCM, ka.SymmetricAlgorithm)

		want, ok := generated[ka.TenantID]
		require.True(t, ok, "listed twice, or under no tenant that has the key: %q", ka.TenantID)
		delete(generated, ka.TenantID)
		handle, err := b.FindSecretKey(ka)
		require.NoError(t, err)
		assert.Equal(t, want, handle)
	}
}

// TestListKeys_ForeignSecretKeyHasNoAlgorithm lists secret keys this backend
// did not create. Each is named by what the token says of it and carries no
// algorithm, which is what keeps it out of the service's lookups; only a key
// that copies the backend's label and ID passes for one of its own.
func TestListKeys_ForeignSecretKeyHasNoAlgorithm(t *testing.T) {
	aes := [2]uint{pkcs11.CKM_AES_KEY_GEN, pkcs11.CKK_AES}
	generic := [2]uint{pkcs11.CKM_GENERIC_SECRET_KEY_GEN, pkcs11.CKK_GENERIC_SECRET}
	for name, tc := range map[string]struct {
		kind      [2]uint
		label, id string
		cn        string
		algorithm types.SymmetricAlgorithm
	}{
		"label only":              {kind: aes, label: "foreign", cn: "foreign"},
		"label is the CN":         {kind: aes, label: "foreign", id: "foreign", cn: "foreign"},
		"label form, another ID":  {kind: aes, label: "x.", id: "\x07", cn: "x."},
		"label form, no ID":       {kind: aes, label: "x.", cn: "x."},
		"no label":                {kind: aes, id: "\x07\xff", cn: "07ff"},
		"no label and no ID":      {kind: aes},
		"empty name":              {kind: aes, label: ".", id: ".", cn: "."},
		"tenant of a plain name":  {kind: aes, label: "tenant=t/x.", id: "tenant=t/x.", cn: "tenant=t/x."},
		"not AES":                 {kind: generic, label: "x.", id: "x.", cn: "x."},
		"copies the label and ID": {kind: aes, label: "x.", id: "x.", cn: "x", algorithm: types.SymmetricAES256GCM},
	} {
		t.Run(name, func(t *testing.T) {
			b := newProvisionedBackend(t, "list-foreign-secret")
			generateForeignSecretKey(t, b, tc.kind[0], tc.kind[1], tc.label, tc.id)
			listed, err := b.ListKeys(context.Background())
			require.NoError(t, err)
			require.Len(t, listed, 1)
			assert.Equal(t, tc.cn, listed[0].CN)
			assert.Equal(t, types.KeyTypeSecret, listed[0].KeyType)
			assert.Equal(t, tc.algorithm, listed[0].SymmetricAlgorithm)
			assert.Empty(t, listed[0].TenantID)
		})
	}
}

// TestSecretKeyIsNeverAForeignOne names a key whose label a foreign key has
// under another CKA_ID, and one a key of another type has whole: no operation
// takes the foreign key for it.
func TestSecretKeyIsNeverAForeignOne(t *testing.T) {
	ctx := context.Background()
	b := newProvisionedBackend(t, "foreign-secret-lookup")
	generateForeignSecretKey(t, b, pkcs11.CKM_AES_KEY_GEN, pkcs11.CKK_AES, "x.", "\x07")
	generateForeignSecretKey(t, b, pkcs11.CKM_GENERIC_SECRET_KEY_GEN, pkcs11.CKK_GENERIC_SECRET, "x.", "x.")
	attrs := secretKeyAttrs("x")
	attrs.Exportable = true

	_, err := b.FindSecretKey(attrs)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
	_, err = b.SymmetricEncrypter(ctx, attrs)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)

	// The operations look the key up again in a session of their own.
	encrypter := &pkcs11SymmetricEncrypter{backend: b, attrs: attrs}
	_, err = encrypter.Encrypt([]byte("plaintext"), nil)
	require.ErrorContains(t, err, "key not found")
	_, err = encrypter.Decrypt(&types.EncryptedData{
		Ciphertext: make([]byte, 16), Nonce: make([]byte, 12), Tag: make([]byte, 16),
		Algorithm: string(attrs.SymmetricAlgorithm),
	}, nil)
	require.ErrorContains(t, err, "key not found")
	_, err = encrypter.Encrypt(make([]byte, 16), &types.EncryptOptions{Mode: types.CipherModeCBC})
	require.ErrorContains(t, err, "key not found")

	_, err = b.ExportKey(ctx, attrs, tokenOAEPAlgorithm)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
	require.ErrorIs(t, b.DeleteKey(ctx, attrs), backend.ErrKeyNotFound)

	listed, err := b.ListKeys(ctx)
	require.NoError(t, err)
	assert.Len(t, listed, 2, "the foreign keys stay on the token")
}

// TestReadListedKey_UnreadableKeyIsAnError reads a key object that is gone, as
// one destroyed between the search and the read is: the token's refusal is
// returned, never an entry left out.
func TestReadListedKey_UnreadableKeyIsAnError(t *testing.T) {
	b := newProvisionedBackend(t, "list-keys-unreadable")
	handle, err := b.GenerateSecretKey(&types.KeyAttributes{
		CN:                 "gone",
		KeyType:            types.KeyTypeSecret,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		StoreType:          backend.STORE_PKCS11,
	}, 256)
	require.NoError(t, err)

	for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_SECRET_KEY} {
		err = b.pool.WithSession(func(session pkcs11.SessionHandle) error {
			if class == pkcs11.CKO_PRIVATE_KEY {
				if err := b.p11ctx.DestroyObject(session, handle); err != nil {
					return err
				}
			}
			ka, err := b.readListedKey(context.Background(), session, handle, class)
			assert.Nil(t, ka)
			return err
		})
		var ckErr pkcs11.Error
		require.ErrorAs(t, err, &ckErr)
		assert.Equal(t, pkcs11.Error(pkcs11.CKR_OBJECT_HANDLE_INVALID), ckErr)
	}
}

// TestReadListedKeys_SkipsOnlyADeletedKey reads a search result one of whose
// objects was destroyed since: that one is left out and the others are
// listed. Any other error is returned beside the keys that could be read.
func TestReadListedKeys_SkipsOnlyADeletedKey(t *testing.T) {
	b := newProvisionedBackend(t, "list-keys-deleted")
	generate := func(cn string) pkcs11.ObjectHandle {
		handle, err := b.GenerateSecretKey(secretKeyAttrs(cn), 256)
		require.NoError(t, err)
		return handle
	}
	gone, kept := generate("gone"), generate("kept")
	handles := []pkcs11.ObjectHandle{gone, kept}

	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		if err := b.p11ctx.DestroyObject(session, gone); err != nil {
			return err
		}
		listed, err := b.readListedKeys(context.Background(), session, handles, pkcs11.CKO_SECRET_KEY)
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, "kept", listed[0].CN)
		return nil
	}))

	// A data object has no key type, so reading it as a key fails as reading
	// an unreadable key does. The key after it is still listed.
	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		notAKey, err := b.p11ctx.CreateObject(session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_DATA),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, "not a key"),
		})
		if err != nil {
			return err
		}
		listed, err := b.readListedKeys(context.Background(), session, []pkcs11.ObjectHandle{notAKey, kept}, pkcs11.CKO_SECRET_KEY)
		require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_ATTRIBUTE_TYPE_INVALID))
		require.Len(t, listed, 1)
		assert.Equal(t, "kept", listed[0].CN)
		return nil
	}))

	const noSession = pkcs11.SessionHandle(1 << 30)
	listed, err := b.readListedKeys(context.Background(), noSession, handles, pkcs11.CKO_SECRET_KEY)
	require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_SESSION_HANDLE_INVALID))
	assert.Nil(t, listed)
}

// secretKeyAttrs names an AES-256 key.
func secretKeyAttrs(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:                 cn,
		KeyType:            types.KeyTypeSecret,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		StoreType:          backend.STORE_PKCS11,
	}
}

// TestDeleteKey_DestroysOnlyTheNamedKind deletes, in turn, the AES key and the
// key pair that share a name: the other one stays on the token each time.
func TestDeleteKey_DestroysOnlyTheNamedKind(t *testing.T) {
	ctx := context.Background()
	pair, secret := ecdsaKeyAttrs("shared", elliptic.P256()), secretKeyAttrs("shared")

	for name, tc := range map[string]struct{ deleted, kept *types.KeyAttributes }{
		"secret key": {deleted: secret, kept: pair},
		"key pair":   {deleted: pair, kept: secret},
	} {
		t.Run(name, func(t *testing.T) {
			b := newProvisionedBackend(t, "delete-named-kind")
			_, err := b.GenerateKey(ctx, pair)
			require.NoError(t, err)
			_, err = b.GenerateSecretKey(secret, 256)
			require.NoError(t, err)

			require.NoError(t, b.DeleteKey(ctx, tc.deleted))
			listed, err := b.ListKeys(ctx)
			require.NoError(t, err)
			require.Len(t, listed, 1)
			assert.Equal(t, tc.kept.IsSymmetric(), listed[0].IsSymmetric())

			require.ErrorIs(t, b.DeleteKey(ctx, tc.deleted), backend.ErrKeyNotFound)
		})
	}
}

// TestDeleteKey_SecretKeyOnAFixedPIVSlot deletes an AES key through a backend
// that resolves every name to one PIV slot: the slot's key pair stays.
func TestDeleteKey_SecretKeyOnAFixedPIVSlot(t *testing.T) {
	ctx := context.Background()
	owner := newProvisionedBackend(t, "delete-fixed-slot")
	_, err := owner.GenerateSecretKey(secretKeyAttrs("aes"), 256)
	require.NoError(t, err)

	slot := 1
	piv := &Backend{p11ctx: owner.p11ctx, config: &Config{
		Library: "/usr/lib/libykcs11.so",
		Slot:    &slot,
		SOPIN:   owner.config.SOPIN,
		PIN:     owner.config.PIN,
	}}
	piv.SetSessionPool(owner.Pool())
	require.True(t, piv.fixedKeySlot())

	// SoftHSM refuses a key generated as CKU_SO, so the owner generates the
	// slot's key pair and gives it the slot's ID.
	pair := ecdsaKeyAttrs("slot-key", elliptic.P256())
	_, err = owner.GenerateKey(ctx, pair)
	require.NoError(t, err)
	slotID, err := piv.resolveKeyID(pair)
	require.NoError(t, err)
	require.NoError(t, owner.pool.WithSession(func(session pkcs11.SessionHandle) error {
		for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
			objects, err := owner.findObjectsByClassAndID(session, class, []byte(createKeyID(pair)))
			require.NoError(t, err)
			require.Len(t, objects, 1)
			require.NoError(t, owner.p11ctx.SetAttributeValue(session, objects[0],
				[]*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_ID, slotID)}))
		}
		return nil
	}))

	require.NoError(t, piv.DeleteKey(ctx, secretKeyAttrs("aes")))
	listed, err := owner.ListKeys(ctx)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.False(t, listed[0].IsSymmetric(), "the slot's key pair must stay")
}

// TestVerifyKeyRemoved_SecretKey reports a secret key a token quietly kept.
func TestVerifyKeyRemoved_SecretKey(t *testing.T) {
	b := newProvisionedBackend(t, "verify-removed-secret")
	attrs := secretKeyAttrs("aes")
	_, err := b.GenerateSecretKey(attrs, 256)
	require.NoError(t, err)
	searches, err := b.keyObjectSearches(attrs)
	require.NoError(t, err)

	verify := func(session pkcs11.SessionHandle) error { return b.verifyKeyRemoved(session, searches, attrs.CN) }
	require.ErrorIs(t, b.pool.WithSession(verify), hardware.ErrDeleteNotSupportedOnToken)
	require.NoError(t, b.DeleteKey(context.Background(), attrs))
	require.NoError(t, b.pool.WithSession(verify))
}

// TestCheckKeyAnswer refuses an answer that lacks an attribute, or the value of
// the number that ends it. The ID and the label before it may be empty.
func TestCheckKeyAnswer(t *testing.T) {
	text := pkcs11.NewAttribute(pkcs11.CKA_LABEL, "")
	number := pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES)
	require.NoError(t, checkKeyAnswer([]*pkcs11.Attribute{text, text, number}, 3))
	require.NoError(t, checkKeyAnswer([]*pkcs11.Attribute{number}, 1))

	for name, answer := range map[string][]*pkcs11.Attribute{
		"no attributes":    nil,
		"one missing":      {text, number},
		"one nil":          {text, nil, number},
		"the number empty": {text, text, pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil)},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, checkKeyAnswer(answer, 3), errShortKeyAnswer)
		})
	}
	require.ErrorIs(t, checkKeyAnswer(nil, 1), errShortKeyAnswer)
}
