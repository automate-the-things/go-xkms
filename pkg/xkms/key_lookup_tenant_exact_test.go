// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package xkms

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// tenantKeyState is what a tenant's key looks like from its own tenant: its
// public key and its version record. A system-tenant operation must leave it
// unchanged.
type tenantKeyState struct {
	pem    string
	record *keyversion.Record
	found  bool
}

func tenantKeyOf(t *testing.T, svc *XKMSService, tenant, keyID string) tenantKeyState {
	t.Helper()
	resp, err := svc.GetKey(identityCtx(tenant), "software", keyID)
	require.NoError(t, err)
	require.NotEmpty(t, resp.PublicKeyPEM)
	rec, found, err := svc.KeyVersionStore().Load(context.Background(), tenant, "software", keyID)
	require.NoError(t, err)
	return tenantKeyState{pem: resp.PublicKeyPEM, record: rec, found: found}
}

// unscopedSoftware is the software backend's unscoped (system) view.
func unscopedSoftware(t *testing.T, svc *XKMSService) Backend {
	t.Helper()
	b, err := svc.LookupTenantBackend("software", "")
	require.NoError(t, err)
	_, scoped := b.(*TenantScopedBackend)
	require.False(t, scoped, "the system tenant's view is the unscoped backend")
	return b
}

// platformAttrs is the system tenant's own key keyID in the unscoped view.
func platformAttrs(t *testing.T, b Backend, keyID string) *types.KeyAttributes {
	t.Helper()
	keys, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	for _, attrs := range keys {
		if attrs != nil && attrs.CN == keyID && recordTenant(attrs.TenantID) == "" {
			return attrs
		}
	}
	t.Fatalf("no platform key %q", keyID)
	return nil
}

// setupSameCNKeys is a service with an ECDSA key "k" in the system tenant
// and in the tenants "aaa" and "acme". It asserts the unscoped listing puts
// a tenant's "k" before the platform's, so a first-match lookup answers
// with a tenant's key: the defect these tests pin.
func setupSameCNKeys(t *testing.T) (*XKMSService, map[string]tenantKeyState) {
	t.Helper()
	svc := setupDeriveService(t)
	withKeyPolicyStore(t, svc)
	genKey(t, svc, "aaa", "k", "ecdsa", 0)
	genKey(t, svc, "acme", "k", "ecdsa", 0)
	genKey(t, svc, "", "k", "ecdsa", 0)

	keys, err := unscopedSoftware(t, svc).ListKeys(context.Background())
	require.NoError(t, err)
	first := ""
	for _, attrs := range keys {
		if attrs != nil && attrs.CN == "k" {
			first = recordTenant(attrs.TenantID)
			break
		}
	}
	require.NotEmpty(t, first, "the unscoped listing lists a tenant's key before the platform key")

	return svc, map[string]tenantKeyState{
		"aaa":  tenantKeyOf(t, svc, "aaa", "k"),
		"acme": tenantKeyOf(t, svc, "acme", "k"),
	}
}

func assertTenantKeysUnchanged(t *testing.T, svc *XKMSService, before map[string]tenantKeyState) {
	t.Helper()
	for tenant, want := range before {
		assert.Equal(t, want, tenantKeyOf(t, svc, tenant, "k"), "tenant %q key is unchanged", tenant)
	}
}

// systemCtxs are the two ways a caller is in the system tenant: an identity
// with no TenantID and one naming the reserved system tenant. A ctx with no
// identity is no caller and is refused (TestKeyLookup_NoIdentityIsRefused).
func systemCtxs() map[string]context.Context {
	return map[string]context.Context{
		"empty-tenant":    identityCtx(""),
		"system-identity": identityCtx(qrdbsdk.SystemTenantID),
	}
}

func TestKeyLookup_TenantExact_SystemTenant(t *testing.T) {
	for name, ctx := range systemCtxs() {
		t.Run(name, func(t *testing.T) {
			t.Run("get", func(t *testing.T) {
				svc, tenants := setupSameCNKeys(t)
				b := unscopedSoftware(t, svc)
				want := publicKeyPEMOf(ctx, b, platformAttrs(t, b, "k"))
				require.NotEmpty(t, want)

				resp, err := svc.GetKey(ctx, "software", "k")
				require.NoError(t, err)
				assert.Equal(t, want, resp.PublicKeyPEM, "the platform key's public key")
				for tenant, st := range tenants {
					assert.NotEqual(t, st.pem, resp.PublicKeyPEM, "not tenant %q's key", tenant)
				}
			})

			t.Run("versions", func(t *testing.T) {
				svc, tenants := setupSameCNKeys(t)
				rotate(t, svc, "acme", "k")
				tenants["acme"] = tenantKeyOf(t, svc, "acme", "k")

				resp, err := svc.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: "software", KeyID: "k"})
				require.NoError(t, err)
				require.Len(t, resp.Versions, 1, "the platform key's single version, not acme's two")
				assert.Equal(t, uint32(1), resp.CurrentVersion)

				b := unscopedSoftware(t, svc)
				assert.Equal(t, publicKeyPEMOf(ctx, b, platformAttrs(t, b, "k")), resp.Versions[0].PublicKeyPEM)
				assertTenantKeysUnchanged(t, svc, tenants)
			})

			t.Run("rotate", func(t *testing.T) {
				svc, tenants := setupSameCNKeys(t)
				resp, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "k"})
				require.NoError(t, err)
				assert.Equal(t, uint32(2), resp.KeyVersion)

				rec, found, err := svc.KeyVersionStore().Load(systemCtx(), "", "software", "k")
				require.NoError(t, err)
				require.True(t, found, "the platform key's rotation is recorded")
				assert.Len(t, rec.Versions, 2)
				assertTenantKeysUnchanged(t, svc, tenants)
			})

			t.Run("delete", func(t *testing.T) {
				svc, tenants := setupSameCNKeys(t)
				require.NoError(t, svc.DeleteKey(ctx, "software", "k"))
				purgeDeletedKeys(t, svc)

				_, err := FindKeyAttributes(systemCtx(), unscopedSoftware(t, svc), "k")
				assert.ErrorIs(t, err, ErrKeyNotFound, "the platform key is deleted")
				assertTenantKeysUnchanged(t, svc, tenants)
			})
		})
	}
}

// TestKeyLookup_NoIdentityIsRefused: a ctx with no caller identity never reads
// as the system scope. Every key operation, on an existing key and to create
// one, is refused with auth.ErrUnauthenticated and changes no key.
func TestKeyLookup_NoIdentityIsRefused(t *testing.T) {
	svc, tenants := setupSameCNKeys(t)
	b := unscopedSoftware(t, svc)
	want := publicKeyPEMOf(systemCtx(), b, platformAttrs(t, b, "k"))
	require.NotEmpty(t, want)
	ctx := context.Background()

	_, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "k", Data: []byte("d")})
	assert.ErrorIs(t, err, auth.ErrUnauthenticated, "sign")
	_, err = svc.GetKey(ctx, "software", "k")
	assert.ErrorIs(t, err, auth.ErrUnauthenticated, "get")
	_, err = svc.GetPublicKey(ctx, &transport.GetPublicKeyRequest{Backend: "software", KeyID: "k"})
	assert.ErrorIs(t, err, auth.ErrUnauthenticated, "get public key")
	_, err = svc.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: "software", KeyID: "k"})
	assert.ErrorIs(t, err, auth.ErrUnauthenticated, "list versions")
	_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "k"})
	assert.ErrorIs(t, err, auth.ErrUnauthenticated, "rotate")
	err = svc.DeleteKey(ctx, "software", "k")
	assert.ErrorIs(t, err, auth.ErrUnauthenticated, "delete")
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "created", KeyType: "signing", Algorithm: "ecdsa",
	})
	assert.ErrorIs(t, err, auth.ErrUnauthenticated, "create")

	assert.Equal(t, want, publicKeyPEMOf(systemCtx(), b, platformAttrs(t, b, "k")), "the platform key is unchanged")
	_, err = svc.GetKey(systemCtx(), "software", "k")
	require.NoError(t, err, "the platform key is still there")
	_, err = svc.GetKey(systemCtx(), "software", "created")
	assert.Error(t, err, "no key was created")
	assertTenantKeysUnchanged(t, svc, tenants)
}

func TestKeyLookup_TenantExact_FindKeyAttributes(t *testing.T) {
	svc, _ := setupSameCNKeys(t)
	b := unscopedSoftware(t, svc)
	want := platformAttrs(t, b, "k")

	got, err := FindKeyAttributes(context.Background(), b, "k")
	require.NoError(t, err)
	assert.Equal(t, "", recordTenant(got.TenantID))
	assert.Equal(t, want, got)

	got, err = findKeyAttrs(context.Background(), b, "k")
	require.NoError(t, err)
	assert.Equal(t, "", recordTenant(got.TenantID))
	assert.Equal(t, want, got)
}

func TestKeyLookup_TenantExact_NoPlatformKey(t *testing.T) {
	svc := setupDeriveService(t)
	genKey(t, svc, "aaa", "only", "ecdsa", 0)
	genKey(t, svc, "acme", "only", "ecdsa", 0)
	b := unscopedSoftware(t, svc)

	_, err := FindKeyAttributes(systemCtx(), b, "only")
	assert.ErrorIs(t, err, ErrKeyNotFound)
	_, err = findKeyAttrs(systemCtx(), b, "only")
	assert.ErrorIs(t, err, ErrKeyNotFound)

	for name, ctx := range systemCtxs() {
		t.Run(name, func(t *testing.T) {
			_, err := svc.GetKey(ctx, "software", "only")
			assert.ErrorIs(t, err, ErrKeyNotFound)
			_, err = svc.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: "software", KeyID: "only"})
			assert.ErrorIs(t, err, ErrKeyNotFound)
			_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "only"})
			assert.ErrorIs(t, err, ErrKeyNotFound)
			assert.ErrorIs(t, svc.DeleteKey(ctx, "software", "only"), ErrKeyNotFound)
		})
	}
	tenantKeyOf(t, svc, "aaa", "only")
	tenantKeyOf(t, svc, "acme", "only")
}

func TestKeyLookup_TenantExact_DedicatedTenant(t *testing.T) {
	ctx := identityCtx("acme")

	svc, tenants := setupSameCNKeys(t)
	resp, err := svc.GetKey(ctx, "software", "k")
	require.NoError(t, err)
	assert.Equal(t, tenants["acme"].pem, resp.PublicKeyPEM)

	vers, err := svc.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: "software", KeyID: "k"})
	require.NoError(t, err)
	require.Len(t, vers.Versions, 1)
	assert.Equal(t, tenants["acme"].pem, vers.Versions[0].PublicKeyPEM)

	assert.Equal(t, uint32(2), rotate(t, svc, "acme", "k"))
	rec, found, err := svc.KeyVersionStore().Load(context.Background(), "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	assert.Len(t, rec.Versions, 2)
	assert.Equal(t, tenants["aaa"], tenantKeyOf(t, svc, "aaa", "k"))
	_, found, err = svc.KeyVersionStore().Load(context.Background(), "", "software", "k")
	require.NoError(t, err)
	assert.False(t, found, "the platform key is not rotated")

	require.NoError(t, svc.DeleteKey(ctx, "software", "k"))
	purgeDeletedKeys(t, svc)
	_, err = svc.GetKey(ctx, "software", "k")
	assert.ErrorIs(t, err, ErrKeyNotFound)
	assert.Equal(t, tenants["aaa"], tenantKeyOf(t, svc, "aaa", "k"))
	_, err = FindKeyAttributes(context.Background(), unscopedSoftware(t, svc), "k")
	assert.NoError(t, err, "the platform key still exists")
}

// TestKeyLookup_TenantExact_OmittedTenantIsCaller pins that a request with
// no TenantID resolves in the caller's own tenant: an acme caller reaches
// acme's key, never the system tenant's same-named key, and a no-identity
// caller reaches the system tenant's key.
func TestKeyLookup_TenantExact_OmittedTenantIsCaller(t *testing.T) {
	svc, tenants := setupSameCNKeys(t)
	genKey(t, svc, "", "sysonly", "ecdsa", 0)
	acme := identityCtx("acme")

	own, err := svc.GetPublicKey(acme, &transport.GetPublicKeyRequest{Backend: "software", KeyID: "k"})
	require.NoError(t, err)
	omitted, err := svc.GetPublicKey(acme, &transport.GetPublicKeyRequest{Backend: "software", KeyID: "k"})
	require.NoError(t, err)
	assert.Equal(t, own.PublicKey, omitted.PublicKey, "acme with no TenantID reads acme's key")

	vers, err := svc.ListKeyVersions(acme, &transport.ListKeyVersionsRequest{Backend: "software", KeyID: "k"})
	require.NoError(t, err)
	require.Len(t, vers.Versions, 1)
	assert.Equal(t, tenants["acme"].pem, vers.Versions[0].PublicKeyPEM, "acme with no TenantID lists acme's versions")

	_, err = svc.Sign(acme, &transport.SignRequest{Backend: "software", KeyID: "k", Data: []byte("d")})
	require.NoError(t, err, "acme with no TenantID signs with acme's key")
	_, err = svc.Sign(acme, &transport.SignRequest{Backend: "software", KeyID: "sysonly", Data: []byte("d")})
	assert.Error(t, err, "acme with no TenantID never signs with a system-tenant key")
	_, err = svc.GetPublicKey(acme, &transport.GetPublicKeyRequest{Backend: "software", KeyID: "sysonly"})
	assert.Error(t, err, "acme with no TenantID never reads a system-tenant key")

	sys, err := svc.GetPublicKey(systemCtx(), &transport.GetPublicKeyRequest{Backend: "software", KeyID: "k"})
	require.NoError(t, err)
	assert.NotEqual(t, own.PublicKey, sys.PublicKey, "a system caller with no TenantID reads the system key")
	_, err = svc.Sign(systemCtx(), &transport.SignRequest{Backend: "software", KeyID: "sysonly", Data: []byte("d")})
	assert.NoError(t, err, "a system caller signs with the system tenant's key")
	assertTenantKeysUnchanged(t, svc, tenants)
}

// TestKeyLookup_TenantExact_SealRefusesForeignRequestTenant: SealService is
// outside the kms-caller-identity row, so SealRequest and UnsealRequest still
// carry TenantID. On the embedded path a context naming one tenant and a
// request naming another is refused as a tenant-binding error before any key
// is resolved.
func TestKeyLookup_TenantExact_SealRefusesForeignRequestTenant(t *testing.T) {
	svc, tenants := setupSameCNKeys(t)
	acme := identityCtx("acme")

	_, err := svc.Seal(acme, &transport.SealRequest{Backend: "software", KeyID: "k", Data: []byte("d"), TenantID: "globex"})
	var refusal *TenantBindingError
	require.ErrorAs(t, err, &refusal, "acme cannot seal under globex's key")
	assert.Equal(t, "globex", refusal.TargetTenantID)

	_, err = svc.Unseal(acme, &transport.UnsealRequest{Backend: "software", KeyID: "k", Ciphertext: []byte("ct"), TenantID: "globex"})
	refusal = nil
	require.ErrorAs(t, err, &refusal, "acme cannot unseal under globex's key")
	assert.Equal(t, "globex", refusal.TargetTenantID)

	assertTenantKeysUnchanged(t, svc, tenants)
}

// TestKeyLookup_TenantExact_ExportBindsCaller covers the export and key
// version paths: an acme caller resolves acme's key, never the system key.
func TestKeyLookup_TenantExact_ExportBindsCaller(t *testing.T) {
	svc, tenants := setupSameCNKeys(t)
	genKey(t, svc, "", "sysonly", "ecdsa", 0)
	acme := identityCtx("acme")

	// Same-CN exportable secrets in acme and the system tenant.
	for _, ctx := range []context.Context{acme, systemCtx()} {
		_, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
			KeyID: "ek", Backend: "software",
			KeyType: "Symmetric", Algorithm: "Symmetric", KeySize: 256, Exportable: true,
		})
		require.NoError(t, err)
	}
	material := func(ctx context.Context) ([]byte, error) {
		resp, err := svc.ExportKeyMaterial(ctx, &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: "ek"})
		if err != nil {
			return nil, err
		}
		return resp.KeyMaterial, nil
	}
	own, err := material(acme)
	require.NoError(t, err)
	sys, err := material(systemCtx())
	require.NoError(t, err)
	require.NotEqual(t, own, sys)
	omitted, err := material(acme)
	require.NoError(t, err)
	assert.Equal(t, own, omitted, "acme with no TenantID exports acme's key material")
	assert.NotEqual(t, sys, omitted, "acme with no TenantID never exports the system key's plaintext")

	const wrapAlg = string(backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256)
	// The omitted tenant exports acme's key: the wrapped blob, imported back
	// into acme and exported as material, is acme's secret, not the system's.
	exp, err := svc.ExportKey(acme, &transport.ExportKeyRequest{Backend: "software", KeyID: "ek", Algorithm: wrapAlg})
	require.NoError(t, err, "ExportKey with no TenantID exports acme's key")
	exportable := true
	_, err = svc.ImportKey(acme, &transport.ImportKeyRequest{
		Backend: "software", KeyID: "ek-rt",
		KeyType: "symmetric", KeySize: 256, Exportable: &exportable,
		WrappedKeyMaterial: exp.WrappedKeyMaterial, Algorithm: exp.Algorithm,
		ImportToken: exp.ImportToken, Metadata: exp.Metadata,
	})
	require.NoError(t, err)
	rt, err := svc.ExportKeyMaterial(acme, &transport.ExportKeyMaterialRequest{Backend: "software", KeyID: "ek-rt"})
	require.NoError(t, err)
	assert.Equal(t, own, rt.KeyMaterial, "ExportKey with no TenantID wraps acme's key material")
	assert.NotEqual(t, sys, rt.KeyMaterial, "ExportKey with no TenantID never wraps the system key")

	// A key version update with no TenantID never reaches the system key.
	// Rotate first so version 1 is not current: SetState would disable or
	// retire it if the lookup reached the system key.
	_, err = svc.RotateKey(systemCtx(), &transport.RotateKeyRequest{Backend: "software", KeyID: "sysonly"})
	require.NoError(t, err)
	for _, update := range []struct {
		name string
		call func(*transport.KeyVersionRequest) error
	}{
		{"DisableKeyVersion", func(r *transport.KeyVersionRequest) error { _, err := svc.DisableKeyVersion(acme, r); return err }},
		{"RetireKeyVersion", func(r *transport.KeyVersionRequest) error { _, err := svc.RetireKeyVersion(acme, r); return err }},
	} {
		err = update.call(&transport.KeyVersionRequest{Backend: "software", KeyID: "sysonly", Version: 1})
		require.Error(t, err, "%s with no TenantID never reaches the system key", update.name)
		assert.ErrorIs(t, err, ErrKeyNotFound, "%s with no TenantID looks up acme's key only", update.name)
		var cur *keyversion.CurrentVersionError
		assert.False(t, errors.As(err, &cur), "%s with no TenantID is refused by the lookup, not by SetState", update.name)
		vers, err := svc.ListKeyVersions(systemCtx(), &transport.ListKeyVersionsRequest{Backend: "software", KeyID: "sysonly"})
		require.NoError(t, err)
		require.Len(t, vers.Versions, 2)
		for _, v := range vers.Versions {
			if v.Version == 1 {
				assert.Equal(t, "enabled", v.State, "%s with no TenantID never changes a system-tenant key version", update.name)
			}
		}
	}

	assertTenantKeysUnchanged(t, svc, tenants)
}
