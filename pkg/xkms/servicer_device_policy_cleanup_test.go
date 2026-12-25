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
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// swappedPolicyKeyBackend creates the Ed25519 key it is asked for but
// returns another key, so the key a provisioning reads back under the name
// is not the key its generation returned.
type swappedPolicyKeyBackend struct {
	Backend
}

func (b *swappedPolicyKeyBackend) GenerateEd25519(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if _, err := b.Backend.GenerateEd25519(ctx, attrs); err != nil {
		return nil, err
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	return other, err
}

// policyServiceOver is policyAuthzService with the software backend wrapped
// by wrap.
func policyServiceOver(t *testing.T, wrap func(Backend) Backend) (*XKMSService, context.Context) {
	t.Helper()
	Reset()
	t.Cleanup(Reset)
	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	provider, err := factory(map[string]interface{}{"key_dir": "memory"})
	require.NoError(t, err)
	b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, Initialize(&ServiceConfig{
		Backends:       map[string]Backend{"software": wrap(b)},
		DefaultBackend: "software",
	}))
	svc, err := Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)
	svc.SetAuthorizer(auth.NewAuthorizer(&grantSetRBAC{grants: map[string]bool{permDeviceShare: true}}))
	t.Cleanup(func() { svc.SetAuthorizer(nil) })
	reg, err := devicereg.NewRegistry(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetDeviceRegistry(reg)
	t.Cleanup(func() { svc.SetDeviceRegistry(nil) })
	svc.SetAuditLogger(&audittest.Recorder{})
	t.Cleanup(func() { svc.SetAuditLogger(nil) })
	return svc, auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin", TenantID: "tenant-1"})
}

// TestDeviceSharePolicy_CleanupDeletesOnlyCreatedKey holds that a
// provisioning which reads back a key under the policy key's name that is
// not the key its generation returned refuses it, records nothing, and
// deletes nothing: the cleanup path only ever removes the exact object the
// attempt created (docs/SPEC.md device-policy-document).
func TestDeviceSharePolicy_CleanupDeletesOnlyCreatedKey(t *testing.T) {
	svc, ctx := policyServiceOver(t, func(b Backend) Backend { return &swappedPolicyKeyBackend{Backend: b} })

	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.ErrorIs(t, err, devicereg.ErrPolicyKeyMismatch)

	b, _, err := svc.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
	require.NoError(t, err)
	_, err = findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
	assert.NoError(t, err, "a key this attempt cannot prove it created is not deleted")
	_, err = svc.devices.load().ProvisionedPolicyKey(ctx, "tenant-1")
	assert.ErrorIs(t, err, devicereg.ErrPolicyKeyNotProvisioned, "nothing is recorded")
	_, err = svc.FetchDeviceSharePolicy(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)
}

// TestIsCreatedKey holds that only the generated key's own public key
// proves a read-back key is the created one.
func TestIsCreatedKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	assert.True(t, isCreatedKey(priv, pub))
	assert.False(t, isCreatedKey(priv, otherPub))
	assert.False(t, isCreatedKey(nil, pub), "a generation that returned no key proves nothing")
	assert.False(t, isCreatedKey(struct{}{}, pub), "a key without a public key proves nothing")
}
