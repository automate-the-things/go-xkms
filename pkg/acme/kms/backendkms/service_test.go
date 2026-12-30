// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package backendkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/keyslot"
	"github.com/jeremyhahn/go-xkms/internal/tenantca"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// No two tenant and CA ID pairs share a key name, and one tenant's name
// prefix never matches the names of a tenant whose ID begins with it.
func TestKeyName_TenantsNeverShareANameOrPrefix(t *testing.T) {
	assert.NotEqual(t, KeyName("a-b", "c"), KeyName("a", "b-c"))
	assert.NotEqual(t, KeyName("acme", "x-root"), KeyName("acme-x", "root"))
	assert.False(t, strings.HasPrefix(KeyName("acme-x", kms.TenantRootCAID), KeyName("acme", "")),
		"tenant acme's prefix matches tenant acme-x's key")
	assert.False(t, strings.HasPrefix(KeyName("acme", kms.TenantRootCAID), KeyName("acme-x", "")))
	assert.True(t, tenantca.IsKeyName(KeyName("acme", kms.TenantRootCAID)), "a tenant CA key name must stay reserved")
}

// ListSigningKeys lists the tenant's own CAs by CA ID, not those of a tenant
// whose ID begins with it.
func TestListSigningKeys_OwnTenantOnly(t *testing.T) {
	ctx := context.Background()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	svc := NewForBackend(base)

	_, err = svc.CreateCAKey(ctx, "acme", kms.TenantRootCAID, "ECDSA", nil)
	require.NoError(t, err)
	_, err = svc.CreateCAKey(ctx, "acme-x", kms.TenantRootCAID, "ECDSA", nil)
	require.NoError(t, err)
	_, err = svc.CreateCAKey(ctx, "acme-x", "issuing-1", "ECDSA", nil)
	require.NoError(t, err)

	keys, err := svc.ListSigningKeys(ctx, "acme")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, kms.TenantRootCAID, keys[0].KeyID)
	assert.Equal(t, kms.KeyPurposeTenantRootCA, keys[0].Purpose)

	keys, err = svc.ListSigningKeys(ctx, "acme-x")
	require.NoError(t, err)
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, k.KeyID)
	}
	assert.ElementsMatch(t, []string{kms.TenantRootCAID, "issuing-1"}, ids)
}

// Google Cloud KMS takes key names of at most 63 characters, whatever the
// tenant ID; the longest one admitted is a SPIFFE trust domain of 255 bytes.
func TestKeyName_FitsEveryBackend(t *testing.T) {
	longest := strings.Repeat("t", 255)
	require.NoError(t, spiffe.ValidateTrustDomain(longest))
	require.Error(t, spiffe.ValidateTrustDomain(longest+"t"))
	admitted := regexp.MustCompile(`^[a-zA-Z0-9_-]{1,63}$`)
	suffix := strings.Repeat("0123456789abcdef", 2)
	seen := map[string]string{}
	for _, tenant := range []string{"a", "6f1c1f5e-0d52-4c3f-9a53-0f0a4e6f2b11", "6f1c1f5e-0d52-4c3f-9a53-0f0a4e6f2b12", longest, longest[1:]} {
		for _, caID := range []string{
			kms.TenantRootCAID, "intermediate", kms.TenantInspectionCAIDPrefix + suffix,
			"int-kubernetes-cluster-" + suffix, "int-kubernetes-front-proxy-" + suffix, "int-kubernetes-front-proxy-" + suffix[1:],
		} {
			name := KeyName(tenant, caID)
			assert.Regexp(t, admitted, name, "tenant of %d characters, CA %s", len(tenant), caID)
			assert.True(t, tenantca.IsKeyName(name), "%s must stay reserved", name)
			assert.Equal(t, name, KeyName(tenant, caID))
			pair := tenant + "/" + caID
			assert.Empty(t, seen[name], "%s shares its name", pair)
			seen[name] = pair
		}
	}
	assert.Equal(t, "tenant-ca-1-a-root", KeyName("a", kms.TenantRootCAID), "a name that fits is kept")
	fits := strings.Repeat("c", maxKeyNameLen-len(KeyName("a", "")))
	assert.Equal(t, KeyName("a", "")+fits, KeyName("a", fits))
	assert.NotContains(t, KeyName("a", fits+"c"), fits)
}

// CAs with hashed key names are found by a new service over the same backend,
// listed for their own tenant only, and deleted by the KeyID of the listing.
func TestListSigningKeys_HashedNames(t *testing.T) {
	ctx := context.Background()
	base := newSoftwareBase(t)
	tenant := strings.Repeat("t", 255)
	inspection := kms.TenantInspectionCAIDPrefix + "0123456789abcdef"
	public := map[string]crypto.PublicKey{}
	for _, caID := range []string{kms.TenantRootCAID, "int-1", inspection} {
		signer, err := NewForBackend(base).CreateCAKey(ctx, tenant, caID, "ECDSA", nil)
		require.NoError(t, err)
		public[caID] = signer.Public()
	}
	_, err := NewForBackend(base).CreateCAKey(ctx, tenant[1:], "int-1", "ECDSA", nil)
	require.NoError(t, err)

	svc := NewForBackend(base)
	for caID, want := range public {
		signer, err := svc.CASigner(ctx, tenant, caID)
		require.NoError(t, err)
		assert.True(t, samePublicKey(want, signer.Public()), caID)
	}
	keys, err := svc.ListSigningKeys(ctx, tenant)
	require.NoError(t, err)
	purposes := map[kms.KeyPurpose]string{}
	for _, k := range keys {
		purposes[k.Purpose] = k.KeyID
	}
	assert.Equal(t, map[kms.KeyPurpose]string{
		kms.KeyPurposeTenantRootCA:         kms.TenantRootCAID,
		kms.KeyPurposeTenantIntermediateCA: KeyName(tenant, "int-1"),
		kms.KeyPurposeTenantInspectionCA:   KeyName(tenant, inspection),
	}, purposes)
	require.Len(t, keys, len(purposes))

	for _, k := range keys {
		require.NoError(t, svc.DeleteSigningKey(ctx, tenant, k.KeyID))
	}
	keys, err = svc.ListSigningKeys(ctx, tenant)
	require.NoError(t, err)
	assert.Empty(t, keys)
	keys, err = svc.ListSigningKeys(ctx, tenant[1:])
	require.NoError(t, err)
	assert.Len(t, keys, 1)
}

// A backend with a fixed key slot puts every generated key in one slot, so a
// second CA key would overwrite the first: the service refuses to provision
// on it, and the first key stays the only key the slot ever received.
func TestCreateCAKey_RefusesFixedSlotBackend(t *testing.T) {
	ctx := context.Background()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	unregister := keyslot.Register(func(p any) (bool, bool) {
		if p == base.KeyProvider() {
			return true, true
		}
		return false, false
	})
	t.Cleanup(unregister)
	svc := NewForBackend(base)

	_, err = svc.CreateCAKey(ctx, "acme", kms.TenantRootCAID, "ECDSA", nil)
	require.ErrorIs(t, err, ErrFixedSlot)
	_, err = svc.CreateCAKey(ctx, "acme", "int-issuing-1", "ECDSA", nil)
	require.ErrorIs(t, err, ErrFixedSlot)
	keys, err := base.ListKeys(ctx)
	require.NoError(t, err)
	assert.Empty(t, keys, "a fixed-slot backend must receive no tenant CA key")
}

// A signing key request names its size or curve: the key made has that size
// or curve, and a request the service cannot honour is refused, never served
// with a weaker key.
func TestCreateSigningKey_HonoursOrRefusesTheRequestedAlgorithm(t *testing.T) {
	ctx := context.Background()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	svc := NewForBackend(base)

	_, err = svc.CreateSigningKey(ctx, "rsa", kms.KeyPurposeTenantRootCA, "RSA-4096")
	require.NoError(t, err)
	signer, err := svc.CASigner(ctx, "rsa", kms.TenantRootCAID)
	require.NoError(t, err)
	rsaPub, ok := signer.Public().(*rsa.PublicKey)
	require.True(t, ok, "RSA-4096 must make an RSA key")
	assert.Equal(t, 4096, rsaPub.N.BitLen())

	_, err = svc.CreateSigningKey(ctx, "ec", kms.KeyPurposeTenantRootCA, "ECDSA-P384")
	require.NoError(t, err)
	signer, err = svc.CASigner(ctx, "ec", kms.TenantRootCAID)
	require.NoError(t, err)
	ecPub, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok, "ECDSA-P384 must make an ECDSA key")
	assert.Equal(t, elliptic.P384(), ecPub.Curve)

	for _, weak := range []string{"RSA-1024", "ECDSA-P192", "RSA-4097", "ECX"} {
		_, err = svc.CreateSigningKey(ctx, "weak", kms.KeyPurposeTenantRootCA, weak)
		require.ErrorIs(t, err, kms.ErrInvalidInput, weak)
	}
	keys, err := svc.ListSigningKeys(ctx, "weak")
	require.NoError(t, err)
	assert.Empty(t, keys, "a refused algorithm must make no key")
}

// gatedBackend makes concurrent CreateCAKey calls meet inside the existing-key
// lookup: each ListKeys waits a moment for a second caller before it lists.
type gatedBackend struct {
	xkms.Backend
	callers   atomic.Int32
	met       chan struct{}
	generated atomic.Int32
}

// GenerateECDSA counts the generates that reach the backend: a backend may
// replace a key of the same name rather than refuse it.
func (g *gatedBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	g.generated.Add(1)
	return g.Backend.GenerateECDSA(ctx, attrs)
}

func newGatedBackend(b xkms.Backend) *gatedBackend {
	return &gatedBackend{Backend: b, met: make(chan struct{})}
}

func (g *gatedBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if g.callers.Add(1) == 2 {
		close(g.met)
	}
	select {
	case <-g.met:
	case <-time.After(200 * time.Millisecond):
	}
	return g.Backend.ListKeys(ctx)
}

// Concurrent creations of one tenant CA key make one key: the second is
// refused, never generated beside the first.
func TestCreateCAKey_ConcurrentCreationsMakeOneKey(t *testing.T) {
	ctx := context.Background()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	gated := newGatedBackend(base)
	svc := NewForBackend(gated)

	var wg sync.WaitGroup
	var ok atomic.Int32
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.CreateCAKey(ctx, "acme", kms.TenantRootCAID, "ECDSA", nil); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), ok.Load(), "exactly one concurrent creation must succeed")
	assert.Equal(t, int32(1), gated.generated.Load(), "the backend must receive one generate for one CA key")
}

// newSoftwareBase is an xkms backend over the in-memory software provider.
func newSoftwareBase(t *testing.T) xkms.Backend {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	return base
}

// The tenant CA signers the service hands out sign and show their public
// key; none is the private key itself, which a caller could read or copy.
func TestCASigner_NeverHandsOutThePrivateKey(t *testing.T) {
	ctx := context.Background()
	svc := NewForBackend(newSoftwareBase(t))
	for _, alg := range []x509.PublicKeyAlgorithm{x509.ECDSA, x509.RSA, x509.Ed25519} {
		tenant := "t-" + alg.String()
		created, err := svc.CreateCAKey(ctx, tenant, kms.TenantRootCAID, alg.String(), nil)
		require.NoError(t, err)
		found, err := svc.CASigner(ctx, tenant, kms.TenantRootCAID)
		require.NoError(t, err)
		for _, signer := range []crypto.Signer{created, found} {
			switch signer.(type) {
			case *ecdsa.PrivateKey, *rsa.PrivateKey, ed25519.PrivateKey, *ed25519.PrivateKey:
				t.Fatalf("%s: the signer is the private key %T", alg, signer)
			}
			_, isDecrypter := signer.(crypto.Decrypter)
			assert.False(t, isDecrypter, "%s: the signer must expose only Public and Sign", alg)
		}
	}
}

// A tenant CA signer obtained before DeleteCA stops signing once the
// backend key is deleted: no handle keeps the key in memory.
func TestCASigner_StopsSigningAfterDeleteCA(t *testing.T) {
	ctx := context.Background()
	svc := NewForBackend(newSoftwareBase(t))
	created, err := svc.CreateCAKey(ctx, "t-del", kms.TenantRootCAID, "ECDSA", nil)
	require.NoError(t, err)
	found, err := svc.CASigner(ctx, "t-del", kms.TenantRootCAID)
	require.NoError(t, err)
	digest := make([]byte, 32)
	for _, signer := range []crypto.Signer{created, found} {
		_, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
		require.NoError(t, err)
	}
	require.NoError(t, svc.DeleteCA(ctx, "t-del", kms.TenantRootCAID))
	for _, signer := range []crypto.Signer{created, found} {
		_, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
		require.ErrorIs(t, err, kms.ErrKeyNotFound, "a signer obtained before deletion must stop signing")
	}
}

// failSignerBackend refuses to hand out a signer while fail is set.
type failSignerBackend struct {
	xkms.Backend
	fail atomic.Bool
}

func (f *failSignerBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if f.fail.Load() {
		return nil, errors.New("signer unavailable")
	}
	return f.Backend.Signer(ctx, attrs)
}

// A key generated for a tenant CA whose signer cannot then be had is
// deleted, so the CA is not left with a key no one holds and a retry
// can create it.
func TestCreateCAKey_SignerFailureLeavesNoKey(t *testing.T) {
	ctx := context.Background()
	base := newSoftwareBase(t)
	b := &failSignerBackend{Backend: base}
	b.fail.Store(true)
	svc := NewForBackend(b)

	_, err := svc.CreateCAKey(ctx, "acme", kms.TenantRootCAID, "ECDSA", nil)
	require.Error(t, err)
	keys, err := base.ListKeys(ctx)
	require.NoError(t, err)
	assert.Empty(t, keys, "a key whose signer failed must not be left behind")

	b.fail.Store(false)
	_, err = svc.CreateCAKey(ctx, "acme", kms.TenantRootCAID, "ECDSA", nil)
	require.NoError(t, err, "a retry after a signer failure must create the key")
}

// untaggedListBackend lists keys without their tenant, as the GCP KMS
// backend does.
type untaggedListBackend struct {
	xkms.Backend
}

func (u *untaggedListBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	keys, err := u.Backend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*types.KeyAttributes, 0, len(keys))
	for _, k := range keys {
		c := *k
		c.TenantID = ""
		out = append(out, &c)
	}
	return out, nil
}

// A tenant CA key on a backend that lists keys without their tenant is still
// found by its name, which carries the tenant, and is not made twice.
func TestCASigner_FindsKeyListedWithoutTenant(t *testing.T) {
	ctx := context.Background()
	svc := NewForBackend(&untaggedListBackend{Backend: newSoftwareBase(t)})
	_, err := svc.CreateCAKey(ctx, "acme", kms.TenantRootCAID, "ECDSA", nil)
	require.NoError(t, err)
	_, err = svc.CASigner(ctx, "acme", kms.TenantRootCAID)
	require.NoError(t, err)
	_, err = svc.CreateCAKey(ctx, "acme", kms.TenantRootCAID, "ECDSA", nil)
	require.Error(t, err, "an existing key must be found and the creation refused")
	_, err = svc.CASigner(ctx, "other", kms.TenantRootCAID)
	require.ErrorIs(t, err, kms.ErrKeyNotFound, "another tenant must not find the key")
}
