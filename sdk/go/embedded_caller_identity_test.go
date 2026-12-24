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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// embeddedTenantCtx is the ctx an embedding host passes for a caller of
// tenant: the identity is the only place the tenant comes from.
func embeddedTenantCtx(tenant string) context.Context {
	return WithIdentity(context.Background(), &QRDBIdentity{Subject: tenant + "-host", TenantID: tenant})
}

// newCallerIdentityClient returns an embedded client with the key-version
// and key-policy stores wired, holding key "acme-sig" in tenant acme and
// "globex-sig" in tenant globex.
func newCallerIdentityClient(t *testing.T) Client {
	t.Helper()
	Reset()
	t.Cleanup(Reset)

	versions, err := NewKeyVersionStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	policies, err := NewKeyPolicyStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	client, err := NewEmbeddedClient(EmbeddedServiceConfig{
		KeyDir: t.TempDir(), KeyVersions: versions, KeyPolicies: policies,
		KeyUseAudit: audittest.Discard{},
	})
	require.NoError(t, err)

	for tenant, keyID := range map[string]string{"acme": "acme-sig", "globex": "globex-sig"} {
		_, err := client.GenerateKey(embeddedTenantCtx(tenant), &GenerateKeyRequest{
			KeyID: keyID, KeyType: "signing", Algorithm: "ecdsa",
		})
		require.NoError(t, err, "generating %s for %s", keyID, tenant)
	}
	return client
}

// embeddedKeyIDs lists the key IDs the caller on ctx sees.
func embeddedKeyIDs(t *testing.T, client Client, ctx context.Context) []string {
	t.Helper()
	resp, err := client.ListKeys(ctx, "")
	require.NoError(t, err)
	ids := make([]string, 0, len(resp.Keys))
	for _, k := range resp.Keys {
		ids = append(ids, k.KeyID)
	}
	return ids
}

// requireGlobexIntact asserts globex still holds and signs with its key.
func requireGlobexIntact(t *testing.T, client Client) {
	t.Helper()
	globex := embeddedTenantCtx("globex")
	assert.Equal(t, []string{"globex-sig"}, embeddedKeyIDs(t, client, globex), "globex's keys changed")
	_, err := client.Sign(globex, &SignRequest{KeyID: "globex-sig", Data: []byte("d")})
	require.NoError(t, err, "globex can no longer sign with its key")
}

// TestEmbeddedClient_CallerIdentity_OwnTenantKeys proves an embedding host
// with tenant A on ctx generates, signs, lists, gets and deletes its own keys
// with no tenant in any request, and each tenant lists only its own keys.
func TestEmbeddedClient_CallerIdentity_OwnTenantKeys(t *testing.T) {
	client := newCallerIdentityClient(t)
	acme := embeddedTenantCtx("acme")

	_, err := client.Sign(acme, &SignRequest{KeyID: "acme-sig", Data: []byte("d")})
	require.NoError(t, err, "acme signs with its own key")
	got, err := client.GetKey(acme, "", "acme-sig")
	require.NoError(t, err, "acme gets its own key")
	assert.Equal(t, "acme-sig", got.KeyID)
	assert.Equal(t, []string{"acme-sig"}, embeddedKeyIDs(t, client, acme))

	_, err = client.DeleteKey(acme, "", "acme-sig")
	require.NoError(t, err, "acme deletes its own key")
	_, err = client.Sign(acme, &SignRequest{KeyID: "acme-sig", Data: []byte("d")})
	require.Error(t, err, "a deleted key still signs")
	requireGlobexIntact(t, client)
}

// TestEmbeddedClient_CallerIdentity_ForeignKeyRefusedAsMissing proves every
// path refuses tenant B's key ID to a tenant A caller exactly as it refuses a
// key that does not exist (the TenantBindingError rule: a foreign tenant's
// key is indistinguishable from a missing one), and leaves B's key intact.
func TestEmbeddedClient_CallerIdentity_ForeignKeyRefusedAsMissing(t *testing.T) {
	paths := []struct {
		name string
		call func(c Client, ctx context.Context, keyID string) error
	}{
		{"sign", func(c Client, ctx context.Context, keyID string) error {
			_, err := c.Sign(ctx, &SignRequest{KeyID: keyID, Data: []byte("d")})
			return err
		}},
		{"get", func(c Client, ctx context.Context, keyID string) error {
			_, err := c.GetKey(ctx, "", keyID)
			return err
		}},
		{"delete", func(c Client, ctx context.Context, keyID string) error {
			_, err := c.DeleteKey(ctx, "", keyID)
			return err
		}},
	}
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			client := newCallerIdentityClient(t)
			acme := embeddedTenantCtx("acme")

			missErr := p.call(client, acme, "no-such-key")
			require.Error(t, missErr, "a missing key is refused")
			crossErr := p.call(client, acme, "globex-sig")
			require.Error(t, crossErr, "acme reached globex's key")
			assert.Equal(t, missErr.Error(), crossErr.Error(),
				"a foreign tenant's key must be refused like a missing one")
			requireGlobexIntact(t, client)
		})
	}
}

// TestEmbeddedClient_CallerIdentity_GenerateStaysInOwnTenant proves that
// generating under tenant B's key ID creates the caller's own key in its own
// tenant and never replaces or reaches B's.
func TestEmbeddedClient_CallerIdentity_GenerateStaysInOwnTenant(t *testing.T) {
	client := newCallerIdentityClient(t)
	acme := embeddedTenantCtx("acme")

	_, err := client.GenerateKey(acme, &GenerateKeyRequest{KeyID: "globex-sig", KeyType: "signing", Algorithm: "ecdsa"})
	require.NoError(t, err, "acme's key of the same ID lives in acme's tenant")
	assert.ElementsMatch(t, []string{"acme-sig", "globex-sig"}, embeddedKeyIDs(t, client, acme))

	acmeKey, err := client.GetKey(acme, "", "globex-sig")
	require.NoError(t, err)
	globexKey, err := client.GetKey(embeddedTenantCtx("globex"), "", "globex-sig")
	require.NoError(t, err)
	assert.NotEqual(t, globexKey.PublicKeyPEM, acmeKey.PublicKeyPEM, "acme's key replaced or aliased globex's")
	requireGlobexIntact(t, client)
}
