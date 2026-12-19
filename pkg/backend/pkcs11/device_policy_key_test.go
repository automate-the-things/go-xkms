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

//go:build pkcs11

package pkcs11

import (
	"context"
	"crypto"
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/devicepolicykey"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// policyKeyAttrs builds the attributes of tenant's device-share policy key.
func policyKeyAttrs(tenant string) *types.KeyAttributes {
	attrs := ed25519KeyAttrs(devicepolicykey.KeyCN)
	attrs.TenantID = tenant
	return attrs
}

// listedPolicyKey returns the listed device-share policy key of tenant, or
// nil.
func listedPolicyKey(t *testing.T, b *Backend, tenant string) *types.KeyAttributes {
	t.Helper()
	keys, err := b.ListKeys(context.Background())
	require.NoError(t, err)
	var found *types.KeyAttributes
	for _, k := range keys {
		if k != nil && k.CN == devicepolicykey.KeyCN && k.TenantID == tenant {
			require.Nil(t, found, "tenant %q lists one policy key", tenant)
			found = k
		}
	}
	return found
}

// TestDeviceSharePolicyKey_TenantsShareOneToken holds that the device-share
// policy keys of two tenants and the system on one token are three objects
// under three token IDs, that each lists back with its tenant and resolves
// to its own key, and that deleting one tenant's key, as a failed
// provisioning does, never removes or replaces another's (docs/SPEC.md
// device-policy-document).
func TestDeviceSharePolicyKey_TenantsShareOneToken(t *testing.T) {
	ctx := context.Background()
	b := newProvisionedBackend(t, "device-policy-tenants")
	session := openIntrospectionSession(t, b)

	system := policyKeyAttrs("")
	tenantA := policyKeyAttrs("tenant-a")
	tenantB := policyKeyAttrs("tenant-b")

	_, err := b.GenerateKey(ctx, system)
	require.NoError(t, err)
	_, err = b.Signer(ctx, tenantA)
	require.ErrorIs(t, err, backend.ErrKeyNotFound, "a tenant policy key must never fall back to the system object")
	_, err = b.GenerateKey(ctx, tenantA)
	require.NoError(t, err)
	_, err = b.GenerateKey(ctx, tenantB)
	require.NoError(t, err)

	ids := map[string][]byte{
		"":         []byte(devicepolicykey.KeyCN + ".ed25519"),
		"tenant-a": []byte("tenant=tenant-a/" + devicepolicykey.KeyCN + ".ed25519"),
		"tenant-b": []byte("tenant=tenant-b/" + devicepolicykey.KeyCN + ".ed25519"),
	}
	for tenant, id := range ids {
		assert.Equal(t, 1, countObjects(t, b, session, pkcs11.CKO_PRIVATE_KEY, id), "tenant %q has one policy key object", tenant)
	}

	publics := map[string]crypto.PublicKey{}
	for _, tenant := range []string{"", "tenant-a", "tenant-b"} {
		listed := listedPolicyKey(t, b, tenant)
		require.NotNil(t, listed, "tenant %q's policy key lists back with its tenant", tenant)
		signer, err := b.Signer(ctx, listed)
		require.NoError(t, err, "the listed attributes of tenant %q resolve", tenant)
		publics[tenant] = signer.Public()
	}
	assert.NotEqual(t, publics[""], publics["tenant-a"])
	assert.NotEqual(t, publics[""], publics["tenant-b"])
	assert.NotEqual(t, publics["tenant-a"], publics["tenant-b"])

	// A failed provisioning for tenant-a deletes its own key only.
	require.NoError(t, b.DeleteKey(ctx, listedPolicyKey(t, b, "tenant-a")))
	assert.Equal(t, 0, countObjects(t, b, session, pkcs11.CKO_PRIVATE_KEY, ids["tenant-a"]))
	assert.Nil(t, listedPolicyKey(t, b, "tenant-a"))
	for _, tenant := range []string{"", "tenant-b"} {
		assert.Equal(t, 1, countObjects(t, b, session, pkcs11.CKO_PRIVATE_KEY, ids[tenant]), "tenant %q's policy key survives", tenant)
		listed := listedPolicyKey(t, b, tenant)
		require.NotNil(t, listed)
		signer, err := b.Signer(ctx, listed)
		require.NoError(t, err)
		assert.Equal(t, publics[tenant], signer.Public(), "tenant %q's policy key is not replaced", tenant)
	}

	// Provisioning tenant-a again creates a new key beside the others.
	_, err = b.GenerateKey(ctx, tenantA)
	require.NoError(t, err)
	for _, tenant := range []string{"", "tenant-b"} {
		signer, err := b.Signer(ctx, listedPolicyKey(t, b, tenant))
		require.NoError(t, err)
		assert.Equal(t, publics[tenant], signer.Public())
	}
}


// TestDeviceSharePolicyKey_NotExtractable holds that the generated policy
// key's private object carries CKA_EXTRACTABLE false, set by the template
// rather than left to the token's default, and CKA_SENSITIVE true.
func TestDeviceSharePolicyKey_NotExtractable(t *testing.T) {
	ctx := context.Background()
	b := newProvisionedBackend(t, "device-policy-extractable")
	session := openIntrospectionSession(t, b)

	attrs := policyKeyAttrs("tenant-a")
	_, err := b.GenerateKey(ctx, attrs)
	require.NoError(t, err)

	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_ID, []byte("tenant=tenant-a/"+devicepolicykey.KeyCN+".ed25519")),
	}
	require.NoError(t, b.p11ctx.FindObjectsInit(session, template))
	handles, _, err := b.p11ctx.FindObjects(session, 2)
	require.NoError(t, err)
	require.NoError(t, b.p11ctx.FindObjectsFinal(session))
	require.Len(t, handles, 1)

	got, err := b.p11ctx.GetAttributeValue(session, handles[0], []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil),
	})
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, []byte{0}, got[0].Value, "CKA_EXTRACTABLE is false")
	assert.Equal(t, []byte{1}, got[1].Value, "CKA_SENSITIVE is true")

	// The template sets it, so a token whose default is extractable
	// still makes the key non-extractable.
	var set bool
	for _, a := range ed25519PrivateKeyTemplate([]byte("l"), []byte("i")) {
		if a.Type == pkcs11.CKA_EXTRACTABLE {
			set = true
			assert.Equal(t, []byte{0}, a.Value, "the template's CKA_EXTRACTABLE is false")
		}
	}
	assert.True(t, set, "the template sets CKA_EXTRACTABLE")
}

// TestCreateKeyID_DevicePolicyKeyTenantScoped holds that only a tenant's
// device-share policy key takes the tenant-scoped token ID, in any letter
// case, and that the system's keeps the unscoped ID.
func TestCreateKeyID_DevicePolicyKeyTenantScoped(t *testing.T) {
	attrs := policyKeyAttrs("tenant-a")
	assert.Equal(t, "tenant=tenant-a/"+devicepolicykey.KeyCN+".ed25519", createKeyID(attrs))
	attrs.CN = "XKMS-Device-Share-Policy"
	assert.Equal(t, "tenant=tenant-a/XKMS-Device-Share-Policy.ed25519", createKeyID(attrs))
	assert.Equal(t, devicepolicykey.KeyCN+".ed25519", createKeyID(policyKeyAttrs("")))
	other := ed25519KeyAttrs("app-signing")
	other.TenantID = "tenant-a"
	assert.Equal(t, "app-signing.ed25519", createKeyID(other))
}
