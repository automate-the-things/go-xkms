package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/keyslot"
	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/internal/leaselock/leaselocktest"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newTenantCAKeyTestFactory returns a factory bound to a real software
// backend, with the given tenants' login CA keys provisioned.
func newTenantCAKeyTestFactory(t *testing.T, tenants ...string) (*tenantCAKeyFactory, xkms.Backend) {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = base.Close() })

	f := newTenantCAKeyFactory()
	require.NoError(t, f.Bind(base, storage.New(), nil))
	for _, id := range tenants {
		require.NoError(t, f.EnsureTenant(context.Background(), id))
	}
	return f, base
}

// tenantSignerPublic is the tenant's login CA public key as xkms reports it,
// read through the tenant-scoped backend and not through the factory.
func tenantSignerPublic(t *testing.T, base xkms.Backend, tenantID string) crypto.PublicKey {
	t.Helper()
	ctx := context.Background()
	scoped := xkms.NewTenantScopedBackend(base, tenantID)
	keys, err := scoped.ListKeys(ctx)
	require.NoError(t, err)
	for _, attrs := range keys {
		if attrs.CN == tenantLoginCAKeyName(tenantID) {
			signer, err := scoped.Signer(ctx, attrs)
			require.NoError(t, err)
			return signer.Public()
		}
	}
	t.Fatalf("tenant %q has no login CA key in the backend", tenantID)
	return nil
}

func TestTenantCAKeyFactory_ProviderSignerIsTenantKey(t *testing.T) {
	ctx := context.Background()
	f, base := newTenantCAKeyTestFactory(t, "tenant-a")

	p, err := f.ProviderForTenant("tenant-a")
	require.NoError(t, err)
	signer, err := p.Signer(ctx)
	require.NoError(t, err)

	want := tenantSignerPublic(t, base, "tenant-a").(*ecdsa.PublicKey)
	assert.True(t, want.Equal(signer.Public()), "the provider's signer is not the tenant-scoped xkms key")

	cert, err := p.Certificate(ctx)
	require.NoError(t, err)
	assert.True(t, cert.IsCA, "the login CA certificate must be a CA")
	assert.True(t, want.Equal(cert.PublicKey), "the certificate does not carry the tenant's key")
	assert.Contains(t, cert.Subject.OrganizationalUnit, "tenant-a")
}

func TestTenantCAKeyFactory_TenantsGetDifferentKeys(t *testing.T) {
	ctx := context.Background()
	f, _ := newTenantCAKeyTestFactory(t, "tenant-a", "tenant-b")

	pa, err := f.ProviderForTenant("tenant-a")
	require.NoError(t, err)
	pb, err := f.ProviderForTenant("tenant-b")
	require.NoError(t, err)
	sa, err := pa.Signer(ctx)
	require.NoError(t, err)
	sb, err := pb.Signer(ctx)
	require.NoError(t, err)

	assert.False(t, sa.Public().(*ecdsa.PublicKey).Equal(sb.Public()),
		"two tenants must never share a login CA key")
}

func TestTenantCAKeyFactory_UnknownTenant(t *testing.T) {
	f, _ := newTenantCAKeyTestFactory(t, "tenant-a")

	_, err := f.ProviderForTenant("tenant-z")
	require.Error(t, err)
	_, err = f.ProviderForTenant("")
	require.Error(t, err)
}

func TestTenantCAKeyFactory_Unbound(t *testing.T) {
	f := newTenantCAKeyFactory()
	_, err := f.ProviderForTenant("tenant-a")
	require.Error(t, err)
	_, err = f.TenantIDs(context.Background())
	require.Error(t, err)
	require.Error(t, f.Bind(nil, storage.New(), nil))
}

func TestTenantCAKeyFactory_TenantIDs(t *testing.T) {
	f, _ := newTenantCAKeyTestFactory(t, "tenant-b", "tenant-a")

	ids, err := f.TenantIDs(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"tenant-a", "tenant-b"}, ids)
}

func TestTenantCAKeyFactory_EnsureTenantIsIdempotent(t *testing.T) {
	ctx := context.Background()
	f, base := newTenantCAKeyTestFactory(t, "tenant-a")
	before := tenantSignerPublic(t, base, "tenant-a").(*ecdsa.PublicKey)

	require.NoError(t, f.EnsureTenant(ctx, "tenant-a"))
	after := tenantSignerPublic(t, base, "tenant-a")
	assert.True(t, before.Equal(after), "EnsureTenant replaced an existing login CA key")
	require.Error(t, f.EnsureTenant(ctx, ""))
}

// sharedTenantCABackends returns two backends over one key store and one
// certificate store: two cluster nodes that share the tenants' keys.
func sharedTenantCABackends(t *testing.T) (xkms.Backend, xkms.Backend) {
	t.Helper()
	keys, certs := storage.New(), storage.New()
	open := func() xkms.Backend {
		provider, err := software.NewBackend(&software.Config{KeyStorage: keys})
		require.NoError(t, err)
		base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: certs})
		require.NoError(t, err)
		t.Cleanup(func() { _ = base.Close() })
		return base
	}
	return open(), open()
}

// staleListBackend hides every key from its first hide ListKeys calls: the
// view of a node that looked before another node generated the key.
type staleListBackend struct {
	xkms.Backend
	hide atomic.Int32
}

func (b *staleListBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if b.hide.Add(-1) >= 0 {
		return nil, nil
	}
	return b.Backend.ListKeys(ctx)
}

// tenantLoginCA returns the public key of the tenant's login CA signer and
// its saved certificate, through the factory.
func tenantLoginCA(t *testing.T, f *tenantCAKeyFactory, tenantID string) (crypto.PublicKey, *x509.Certificate) {
	t.Helper()
	ctx := context.Background()
	p, err := f.ProviderForTenant(tenantID)
	require.NoError(t, err)
	signer, err := p.Signer(ctx)
	require.NoError(t, err)
	cert, err := p.Certificate(ctx)
	require.NoError(t, err)
	require.NotNil(t, cert)
	return signer.Public(), cert
}

// callerLoginCAKey makes a key named like the login CA key in tenantID the
// way a caller could before the name was reserved: through the backend, not
// the provisioning path.
func callerLoginCAKey(t *testing.T, base xkms.Backend, tenantID string) (*xkms.TenantScopedBackend, crypto.Signer) {
	t.Helper()
	ctx := context.Background()
	scoped := xkms.NewTenantScopedBackend(base, tenantID)
	_, err := scoped.GenerateECDSA(ctx, &types.KeyAttributes{
		CN:            tenantLoginCAKeyName(tenantID),
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreSoftware,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	})
	require.NoError(t, err)
	attrs, err := tenantLoginCAKeyAttrs(ctx, base, tenantID)
	require.NoError(t, err)
	signer, err := scoped.Signer(ctx, attrs)
	require.NoError(t, err)
	return scoped, signer
}

// A key named qrdb-login-ca that the provisioning path did not make is a
// collision, not a login CA: before the name was reserved a caller could
// create or import one and keep its private material. The factory neither
// certifies it nor trusts a certificate a caller saved over it.
func TestTenantCAKeyFactory_RefusesKeyWithoutProvisioningProvenance(t *testing.T) {
	ctx := context.Background()
	f, base := newTenantCAKeyTestFactory(t, "tenant-b")

	// tenant-a: a caller's key with a CA certificate the caller made over it.
	scopedA, signerA := callerLoginCAKey(t, base, "tenant-a")
	forged, err := selfSignTenantLoginCA("tenant-a", signerA)
	require.NoError(t, err)
	require.NoError(t, scopedA.SaveCert(ctx, tenantLoginCAKeyCN, forged))
	// tenant-c: a caller's key with no certificate yet.
	scopedC, _ := callerLoginCAKey(t, base, "tenant-c")

	for _, id := range []string{"tenant-a", "tenant-c"} {
		err := f.EnsureTenant(ctx, id)
		assert.ErrorContains(t, err, "collision", id)
		_, err = f.ProviderForTenant(id)
		assert.Error(t, err, "a caller's key is served as %s's login CA", id)
	}

	exists, err := scopedC.CertExists(ctx, tenantLoginCAKeyCN)
	require.NoError(t, err)
	assert.False(t, exists, "a login CA certificate was issued over a caller's key")

	ids, err := f.TenantIDs(ctx)
	require.NoError(t, err)
	assert.NotContains(t, ids, "tenant-a")
	assert.NotContains(t, ids, "tenant-c")
	assert.Contains(t, ids, "tenant-b")
}

func TestTenantCAKeyFactory_ConcurrentNodesConverge(t *testing.T) {
	ctx := context.Background()
	baseA, baseB := sharedTenantCABackends(t)
	claims := storage.New() // shared by the nodes, as the server's shared storage is
	leases := leaselocktest.New()
	a := newTenantCAKeyFactory()
	require.NoError(t, a.Bind(baseA, claims, leases))
	b := newTenantCAKeyFactory()
	stale := &staleListBackend{Backend: baseB}
	stale.hide.Store(1)
	require.NoError(t, b.Bind(stale, claims, leases))

	// Node A provisions first; node B had looked before A generated the key,
	// so its generate collides with A's key.
	require.NoError(t, a.EnsureTenant(ctx, "tenant-a"))
	require.NoError(t, b.EnsureTenant(ctx, "tenant-a"), "a key another node provisioned is not a failure")

	pubA, certA := tenantLoginCA(t, a, "tenant-a")
	pubB, certB := tenantLoginCA(t, b, "tenant-a")
	assert.True(t, pubA.(*ecdsa.PublicKey).Equal(pubB), "both nodes must resolve the one persisted key")
	assert.True(t, certA.Equal(certB), "both nodes must resolve the one saved certificate")
	assert.True(t, pubA.(*ecdsa.PublicKey).Equal(certA.PublicKey), "the certificate must be over the persisted key")

	// Both at once, on a fresh tenant.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, f := range []*tenantCAKeyFactory{a, b} {
		wg.Add(1)
		go func(i int, f *tenantCAKeyFactory) {
			defer wg.Done()
			errs[i] = f.EnsureTenant(ctx, "tenant-b")
		}(i, f)
	}
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	pubA, certA = tenantLoginCA(t, a, "tenant-b")
	pubB, _ = tenantLoginCA(t, b, "tenant-b")
	assert.True(t, pubA.(*ecdsa.PublicKey).Equal(pubB))
	assert.True(t, pubA.(*ecdsa.PublicKey).Equal(certA.PublicKey))
}

// failSaveCertBackend fails its first fail SaveCert calls: a store outage, or
// a process that stopped between the key and the certificate.
type failSaveCertBackend struct {
	xkms.Backend
	fail atomic.Int32
}

func (b *failSaveCertBackend) SaveCert(ctx context.Context, keyID string, cert *x509.Certificate) error {
	// Only the login CA certificate save fails; the records the provisioning
	// path writes first go through.
	if strings.HasSuffix(keyID, tenantLoginCAKeyCN) && b.fail.Add(-1) >= 0 {
		return errors.New("certificate store unavailable")
	}
	return b.Backend.SaveCert(ctx, keyID, cert)
}

func TestTenantCAKeyFactory_RetryAfterSaveCertFailure(t *testing.T) {
	ctx := context.Background()
	_, base := newTenantCAKeyTestFactory(t)
	flaky := &failSaveCertBackend{Backend: base}
	flaky.fail.Store(1)
	f := newTenantCAKeyFactory()
	require.NoError(t, f.Bind(flaky, storage.New(), nil))

	require.Error(t, f.EnsureTenant(ctx, "tenant-a"), "a failed certificate save must fail provisioning")
	before := tenantSignerPublic(t, base, "tenant-a").(*ecdsa.PublicKey)

	// The key is left behind without a certificate; the retry must finish it.
	require.NoError(t, f.EnsureTenant(ctx, "tenant-a"))
	pub, cert := tenantLoginCA(t, f, "tenant-a")
	assert.True(t, before.Equal(pub), "the retry must keep the existing key")
	assert.True(t, before.Equal(cert.PublicKey), "the retry must issue the certificate over the existing key")
	assert.True(t, cert.IsCA)
}

// The lazy path (go-qrdb's native onboarding asking for a tenant's login CA)
// must not take a key left behind by a failed certificate save as a
// provisioned login CA: once the store recovers, the next request finishes
// provisioning over the same key.
func TestTenantCAKeyFactory_LazyRetryAfterSaveCertFailure(t *testing.T) {
	ctx := context.Background()
	_, base := newTenantCAKeyTestFactory(t)
	flaky := &failSaveCertBackend{Backend: base}
	flaky.fail.Store(1)
	f := newTenantCAKeyFactory()
	require.NoError(t, f.Bind(flaky, storage.New(), nil))
	f.TrackTenants(&fakeTenantService{tenants: []string{"tenant-a"}})

	_, err := f.ProviderForTenant("tenant-a")
	require.Error(t, err, "a failed certificate save must fail the lazy provisioning")
	before := tenantSignerPublic(t, base, "tenant-a").(*ecdsa.PublicKey)

	p, err := f.ProviderForTenant("tenant-a")
	require.NoError(t, err)
	cert, err := p.Certificate(ctx)
	require.NoError(t, err, "the lazy retry must save the login CA certificate")
	assert.True(t, before.Equal(cert.PublicKey), "the lazy retry must keep the existing key")
	assert.True(t, cert.IsCA)
}

// cloudKMSLikeProvider creates the key but, like the AWS KMS, Azure Key Vault
// and GCP KMS providers, returns no key from generation: the public key is
// only reachable afterwards through Signer. It records the CN each key was
// generated under, the name those providers address a key by.
type cloudKMSLikeProvider struct {
	types.KeyProvider
	mu        sync.Mutex
	generated []string
}

func (p *cloudKMSLikeProvider) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if _, err := p.KeyProvider.GenerateKey(ctx, attrs); err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.generated = append(p.generated, attrs.CN)
	p.mu.Unlock()
	return nil, nil
}

// A backend that returns no public key at generation still provisions each
// tenant's login CA over the remote key, under a key name that keeps the
// tenant.
func TestTenantCAKeyFactory_BackendWithoutPublicKeyAtGeneration(t *testing.T) {
	ctx := context.Background()
	inner, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	provider := &cloudKMSLikeProvider{KeyProvider: inner}
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = base.Close() })

	f := newTenantCAKeyFactory()
	require.NoError(t, f.Bind(base, storage.New(), nil))
	tenants := []string{"tenant-a", "tenant-b"}
	f.TrackTenants(&fakeTenantService{tenants: tenants})

	for _, id := range tenants {
		require.NoError(t, f.EnsureTenant(ctx, id), "provisioning %s", id)
		p, err := f.ProviderForTenant(id)
		require.NoError(t, err)
		cert, err := p.Certificate(ctx)
		require.NoError(t, err)
		remote := tenantSignerPublic(t, base, id).(*ecdsa.PublicKey)
		assert.True(t, remote.Equal(cert.PublicKey), "the %s login CA must certify the remote key", id)
		assert.True(t, cert.IsCA)
	}

	provider.mu.Lock()
	defer provider.mu.Unlock()
	require.Len(t, provider.generated, len(tenants))
	assert.NotEqual(t, provider.generated[0], provider.generated[1],
		"a provider that addresses keys by name must get one name per tenant")
}

// tenantlessListProvider also lists keys the way the AWS KMS, Azure Key
// Vault and GCP KMS providers do: by name, without the TenantID they were
// generated under.
type tenantlessListProvider struct {
	*cloudKMSLikeProvider
}

func (p *tenantlessListProvider) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	keys, err := p.KeyProvider.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*types.KeyAttributes, 0, len(keys))
	for _, attrs := range keys {
		if attrs == nil {
			continue
		}
		listed := *attrs
		listed.TenantID = ""
		out = append(out, &listed)
	}
	return out, nil
}

// On a provider that lists keys without their TenantID, each tenant's login
// CA key is still found by its name: it is enumerated, signs, and is never
// generated twice.
func TestTenantCAKeyFactory_ProviderListsKeysWithoutTenant(t *testing.T) {
	ctx := context.Background()
	inner, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	provider := &tenantlessListProvider{cloudKMSLikeProvider: &cloudKMSLikeProvider{KeyProvider: inner}}
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = base.Close() })

	f := newTenantCAKeyFactory()
	require.NoError(t, f.Bind(base, storage.New(), nil))
	tenants := []string{"tenant-a", "tenant-b"}
	f.TrackTenants(&fakeTenantService{tenants: tenants})

	for _, id := range tenants {
		require.NoError(t, f.EnsureTenant(ctx, id), "provisioning %s", id)
	}
	// A second boot pass finds the keys instead of generating new ones.
	for _, id := range tenants {
		require.NoError(t, f.EnsureTenant(ctx, id), "reprovisioning %s", id)
		p, err := f.ProviderForTenant(id)
		require.NoError(t, err)
		signer, err := p.Signer(ctx)
		require.NoError(t, err, "the %s login CA signer must resolve", id)
		cert, err := p.Certificate(ctx)
		require.NoError(t, err)
		assert.True(t, signer.Public().(*ecdsa.PublicKey).Equal(cert.PublicKey), "the %s login CA must certify its signer", id)
	}
	provider.mu.Lock()
	assert.Len(t, provider.generated, len(tenants), "each tenant's key is generated once")
	provider.mu.Unlock()

	ids, err := f.TenantIDs(ctx)
	require.NoError(t, err)
	assert.ElementsMatch(t, tenants, ids)
}

// failProvenanceSaveBackend fails the provenance record save while fail is
// positive, the way a store that is down right after key generation does.
type failProvenanceSaveBackend struct {
	xkms.Backend
	fail atomic.Int32
}

func (b *failProvenanceSaveBackend) SaveCert(ctx context.Context, keyID string, cert *x509.Certificate) error {
	if strings.HasSuffix(keyID, tenantLoginCAProvenanceID) && b.fail.Add(-1) >= 0 {
		return errors.New("certificate store unavailable")
	}
	return b.Backend.SaveCert(ctx, keyID, cert)
}

// A provisioning pass that generated the key but could not record its
// provenance is finished by the next pass over the same key, once the store
// is back, instead of being refused as a collision forever.
func TestTenantCAKeyFactory_RecoversAfterFailedProvenanceSave(t *testing.T) {
	ctx := context.Background()
	_, base := newTenantCAKeyTestFactory(t)
	flaky := &failProvenanceSaveBackend{Backend: base}
	flaky.fail.Store(1)
	f := newTenantCAKeyFactory()
	require.NoError(t, f.Bind(flaky, storage.New(), nil))

	require.Error(t, f.EnsureTenant(ctx, "tenant-a"), "a failed provenance save must fail the pass")
	before := tenantSignerPublic(t, base, "tenant-a").(*ecdsa.PublicKey)

	require.NoError(t, f.EnsureTenant(ctx, "tenant-a"), "the next pass must recover the interrupted provisioning")
	p, err := f.ProviderForTenant("tenant-a")
	require.NoError(t, err)
	cert, err := p.Certificate(ctx)
	require.NoError(t, err)
	assert.True(t, before.Equal(cert.PublicKey), "the recovery must keep the generated key")
	assert.True(t, cert.IsCA)
}

// fixedSlotProvider reports what a YubiKey PIV backend configured with one
// slot reports: every key it generates lands in that slot, whatever its name.
type fixedSlotProvider struct{ types.KeyProvider }

// fixedSlotBackend is a backend whose key provider has a fixed slot; it
// counts the keys generated on it.
type fixedSlotBackend struct {
	xkms.Backend
	generated atomic.Int32
}

func (b *fixedSlotBackend) KeyProvider() types.KeyProvider {
	return fixedSlotProvider{b.Backend.KeyProvider()}
}

func (b *fixedSlotBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.generated.Add(1)
	return b.Backend.GenerateECDSA(ctx, attrs)
}

// Every tenant's login CA on a fixed-slot backend would be the same
// hardware key: the second tenant's generate overwrites the first's slot.
// The factory refuses such a backend before it generates anything.
func TestTenantCAKeyFactory_RefusesFixedSlotBackend(t *testing.T) {
	_, base := newTenantCAKeyTestFactory(t)
	piv := &fixedSlotBackend{Backend: base}
	t.Cleanup(keyslot.Register(func(p any) (bool, bool) {
		_, ok := p.(fixedSlotProvider)
		return ok, ok
	}))
	f := newTenantCAKeyFactory()
	require.NoError(t, f.Bind(piv, storage.New(), nil))

	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		err := f.EnsureTenant(context.Background(), tenant)
		require.Error(t, err, tenant)
		assert.ErrorContains(t, err, "fixed key slot")
	}
	assert.Zero(t, piv.generated.Load(), "no key may be generated on a fixed-slot backend")
}

func TestTenantCAKeyFactory_SignatureVerifies(t *testing.T) {
	ctx := context.Background()
	f, base := newTenantCAKeyTestFactory(t, "tenant-a")

	p, err := f.ProviderForTenant("tenant-a")
	require.NoError(t, err)
	signer, err := p.Signer(ctx)
	require.NoError(t, err)

	digest := sha256.Sum256([]byte("login certificate tbs"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	pub := tenantSignerPublic(t, base, "tenant-a").(*ecdsa.PublicKey)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], sig), "the provider's signature does not verify with the xkms public key")
}

// An existing cluster-CA deployment keeps go-qrdb's persisted tenant login
// CAs on upgrade: without the explicit opt-in the factory is not wired, so
// login certificates those CAs issued keep their trusted issuer (Codex P1,
// review 5935040469).
func TestTenantCAKeyProviderOptions(t *testing.T) {
	s := &Server{config: &config.Config{CA: ca.DefaultMultiIdentityCAConfigWithIntermediate()}}
	if opts := s.tenantCAKeyProviderOptions(); len(opts) != 1 {
		t.Fatalf("tenantCAKeyProviderOptions() returned %d options, want 1", len(opts))
	}
	if s.tenantCAKeys == nil {
		t.Fatal("tenantCAKeyProviderOptions() did not install the factory")
	}
	// No backend is loaded yet: the factory refuses until one is.
	if _, err := s.tenantCAKeyBackend(); err == nil {
		t.Fatal("tenantCAKeyBackend() resolved a backend on a server with none")
	}
	// Without the cluster CA the node keeps its own certificate provider.
	noCA := &Server{config: &config.Config{}}
	if opts := noCA.tenantCAKeyProviderOptions(); len(opts) != 0 {
		t.Fatalf("tenantCAKeyProviderOptions() without the cluster CA returned %d options, want 0", len(opts))
	}
	if noCA.tenantCAKeys != nil {
		t.Fatal("tenantCAKeyProviderOptions() installed the factory without the cluster CA")
	}
}

func TestTenantCAKeyProviderOptions_NoCA(t *testing.T) {
	s := &Server{config: &config.Config{}}
	if opts := s.tenantCAKeyProviderOptions(); len(opts) != 0 {
		t.Fatalf("tenantCAKeyProviderOptions() returned %d options, want 0", len(opts))
	}
}

// listFailBackend fails every ListKeys with err, the way a key store that is
// down or refuses the caller does, and counts what the provisioning path
// writes through it.
type listFailBackend struct {
	xkms.Backend
	err       error
	saves     atomic.Int32
	generated atomic.Int32
}

func (b *listFailBackend) ListKeys(context.Context) ([]*types.KeyAttributes, error) {
	return nil, b.err
}

func (b *listFailBackend) SaveCert(ctx context.Context, keyID string, cert *x509.Certificate) error {
	b.saves.Add(1)
	return b.Backend.SaveCert(ctx, keyID, cert)
}

func (b *listFailBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.generated.Add(1)
	return b.Backend.GenerateECDSA(ctx, attrs)
}

// A key lookup that fails is not a missing key: the pass reports the
// failure and neither claims, records intent nor generates (Codex P1,
// review 5972263613).
func TestTenantCAKeyFactory_LookupFailureIsNotAbsence(t *testing.T) {
	ctx := context.Background()
	_, base := newTenantCAKeyTestFactory(t)
	outage := errors.New("key store unavailable")
	broken := &listFailBackend{Backend: base, err: outage}
	f := newTenantCAKeyFactory()
	require.NoError(t, f.Bind(broken, storage.New(), nil))

	err := f.EnsureTenant(ctx, "tenant-a")
	require.ErrorIs(t, err, outage)
	assert.Zero(t, broken.saves.Load(), "a pass that could not look the key up recorded provisioning intent")
	assert.Zero(t, broken.generated.Load(), "a pass that could not look the key up generated a key")
	_, err = f.claims.Get(ctx, tenantLoginCAClaimKey("tenant-a"))
	assert.ErrorIs(t, err, storage.ErrNotFound, "a pass that could not look the key up took the claim")
}

// omittingListBackend lists no keys without failing, the way a PKCS#11
// listing skips an object whose attributes it could not read; signerErr, when
// set, fails every signer lookup.
type omittingListBackend struct {
	xkms.Backend
	signerErr error
	generated atomic.Int32
}

func (b *omittingListBackend) ListKeys(context.Context) ([]*types.KeyAttributes, error) {
	return nil, nil
}

func (b *omittingListBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if b.signerErr != nil {
		return nil, b.signerErr
	}
	return b.Backend.Signer(ctx, attrs)
}

func (b *omittingListBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.generated.Add(1)
	return b.Backend.GenerateECDSA(ctx, attrs)
}

// A listing that omits the existing CA key is not proof of absence: the
// pass finds the key by an exact lookup and generates no second one.
func TestTenantCAKeyFactory_PartialListingIsNotAbsence(t *testing.T) {
	ctx := context.Background()
	f, base := newTenantCAKeyTestFactory(t)
	require.NoError(t, f.EnsureTenant(ctx, "tenant-a"))
	want, err := tenantLoginCAKeyAttrs(ctx, base, "tenant-a")
	require.NoError(t, err)

	partial := &omittingListBackend{Backend: base}
	g := newTenantCAKeyFactory()
	require.NoError(t, g.Bind(partial, f.claims, nil))
	got, err := tenantLoginCAKeyAttrs(ctx, partial, "tenant-a")
	require.NoError(t, err, "an omitted key must be found by the exact lookup")
	assert.Equal(t, want.CN, got.CN)
	require.NoError(t, g.EnsureTenant(ctx, "tenant-a"))
	assert.Zero(t, partial.generated.Load(), "a pass over a partial listing generated a second CA key")
}

// When the listing omits the key and the exact lookup fails for another
// reason than absence, the pass fails and generates nothing.
func TestTenantCAKeyFactory_ExactLookupFailureIsNotAbsence(t *testing.T) {
	ctx := context.Background()
	_, base := newTenantCAKeyTestFactory(t)
	outage := errors.New("token attribute read failed")
	partial := &omittingListBackend{Backend: base, signerErr: outage}
	g := newTenantCAKeyFactory()
	require.NoError(t, g.Bind(partial, storage.New(), nil))

	require.ErrorIs(t, g.EnsureTenant(ctx, "tenant-a"), outage)
	assert.Zero(t, partial.generated.Load(), "a pass that could not prove absence generated a key")
}

// stalledGenerateBackend stalls its provisioner inside the generate call,
// while it holds the tenant's lock: the first GenerateECDSA runs pause
// before it generates, and it ignores its context, the way a PKCS#11
// generate waiting on the token's mutex does. It counts the keys generated
// through it.
type stalledGenerateBackend struct {
	xkms.Backend
	pause     func()
	once      sync.Once
	generated atomic.Int32
}

func (b *stalledGenerateBackend) GenerateECDSA(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if b.pause != nil {
		b.once.Do(b.pause)
	}
	b.generated.Add(1)
	return b.Backend.GenerateECDSA(context.Background(), attrs)
}

// shortTenantLoginCALockTTL shortens the provisioning lock's lease TTL for
// the factories bound after it, so a dead holder's lease expires in the test.
func shortTenantLoginCALockTTL(t *testing.T) time.Duration {
	t.Helper()
	prev := tenantLoginCALockTTL
	tenantLoginCALockTTL = 150 * time.Millisecond
	t.Cleanup(func() { tenantLoginCALockTTL = prev })
	return tenantLoginCALockTTL
}

// A node that died holding a tenant's provisioning lock stops renewing its
// lease: the next pass waits until the lease expires, takes the lock over
// with no operator step and makes the one key (review finding 1).
func TestTenantCAKeyFactory_DeadHolderIsTakenOver(t *testing.T) {
	ctx := context.Background()
	ttl := shortTenantLoginCALockTTL(t)
	base, _ := sharedTenantCABackends(t)
	leases := leaselocktest.New()
	node := &stalledGenerateBackend{Backend: base}
	f := newTenantCAKeyFactory()
	require.NoError(t, f.Bind(node, storage.New(), leases))

	// The dead node took the lease and never renews or releases it.
	key := f.locks.Key("tenant-a")
	_, err := leases.AcquireLease(ctx, key, ttl)
	require.NoError(t, err)

	// While the dead holder's lease is live, no pass provisions.
	short, cancel := context.WithTimeout(ctx, ttl/3)
	defer cancel()
	require.ErrorIs(t, f.EnsureTenant(short, "tenant-a"), context.DeadlineExceeded)
	assert.Zero(t, node.generated.Load(), "a pass generated under a live holder's lock")

	start := time.Now()
	require.NoError(t, f.EnsureTenant(ctx, "tenant-a"), "a dead holder's lock must be taken over once its lease expires")
	assert.Less(t, time.Since(start), 20*ttl, "the takeover waits about one lease TTL")
	assert.EqualValues(t, 1, node.generated.Load())
	assert.EqualValues(t, 2, leases.Acquired(key), "the pass took the dead holder's lease over")
	assert.False(t, leases.Held(key), "the pass released the lock")
	pub, cert := tenantLoginCA(t, f, "tenant-a")
	assert.True(t, pub.(*ecdsa.PublicKey).Equal(cert.PublicKey))
}

// Several nodes provisioning one tenant at once, over the shared lease, make
// exactly one key and all resolve it.
func TestTenantCAKeyFactory_FactoriesMakeOneKey(t *testing.T) {
	ctx := context.Background()
	baseA, baseB := sharedTenantCABackends(t)
	claims := storage.New()
	leases := leaselocktest.New()
	nodes := []*stalledGenerateBackend{{Backend: baseA}, {Backend: baseB}, {Backend: baseA}, {Backend: baseB}}
	factories := make([]*tenantCAKeyFactory, len(nodes))
	for i, node := range nodes {
		factories[i] = newTenantCAKeyFactory()
		require.NoError(t, factories[i].Bind(node, claims, leases))
	}
	errs := make([]error, len(factories))
	var wg sync.WaitGroup
	for i, f := range factories {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = f.EnsureTenant(ctx, "tenant-a")
		}()
	}
	wg.Wait()
	var generated int32
	for i := range factories {
		require.NoError(t, errs[i])
		generated += nodes[i].generated.Load()
	}
	assert.EqualValues(t, 1, generated, "the nodes made more than one key")
	pub0, cert0 := tenantLoginCA(t, factories[0], "tenant-a")
	for _, f := range factories[1:] {
		pub, cert := tenantLoginCA(t, f, "tenant-a")
		assert.True(t, pub0.(*ecdsa.PublicKey).Equal(pub))
		assert.True(t, cert0.Equal(cert))
	}
}


// shortTenantLoginCAProvenanceWait shortens how long adoption waits for
// another pass's provenance, so a test reaches the wait's end quickly.
func shortTenantLoginCAProvenanceWait(t *testing.T) {
	t.Helper()
	prev := tenantLoginCAProvenanceWait
	tenantLoginCAProvenanceWait = 80 * time.Millisecond
	t.Cleanup(func() { tenantLoginCAProvenanceWait = prev })
}

// intentCheckBackend runs onIntentCheck once, the first time a caller asks
// whether a tenant login CA provisioning intent exists, before it answers.
type intentCheckBackend struct {
	xkms.Backend
	once          sync.Once
	onIntentCheck func()
}

func (b *intentCheckBackend) CertExists(ctx context.Context, keyID string) (bool, error) {
	if strings.HasSuffix(keyID, tenantLoginCAIntentID) {
		b.once.Do(b.onIntentCheck)
	}
	return b.Backend.CertExists(ctx, keyID)
}

// adoptedTenantLoginCAKey makes tenant-a's login CA key over base the way a
// provisioning pass does, intent first, and stops before its provenance.
func adoptedTenantLoginCAKey(t *testing.T, base xkms.Backend, intent bool) (*types.KeyAttributes, crypto.Signer) {
	t.Helper()
	ctx := context.Background()
	scoped := xkms.NewTenantScopedBackend(base, "tenant-a")
	if intent {
		require.NoError(t, recordTenantLoginCAIntent(ctx, scoped, "tenant-a"))
	}
	_, err := scoped.GenerateECDSA(ctx, tenantLoginCAKeyGenAttrs("tenant-a"))
	require.NoError(t, err)
	attrs, err := tenantLoginCAKeyAttrs(ctx, base, "tenant-a")
	require.NoError(t, err)
	signer, err := scoped.Signer(ctx, attrs)
	require.NoError(t, err)
	return attrs, signer
}

// The generating pass saves the key's provenance and deletes its intent
// after an adopter's last poll and before the adopter, at the end of its
// wait, asks for the intent: the adopter takes the finished key, not a
// collision (#3300).
func TestTenantCAKeyFactory_AdoptionSeesPassFinishedAtWaitEnd(t *testing.T) {
	shortTenantLoginCAProvenanceWait(t)
	ctx := context.Background()
	base, _ := sharedTenantCABackends(t)
	attrs, signer := adoptedTenantLoginCAKey(t, base, true)
	generator := xkms.NewTenantScopedBackend(base, "tenant-a")
	var provenance *x509.Certificate
	adopterBase := &intentCheckBackend{Backend: base, onIntentCheck: func() {
		var err error
		provenance, err = selfSignTenantLoginCA("tenant-a", signer)
		require.NoError(t, err)
		require.NoError(t, generator.SaveCert(ctx, tenantLoginCAProvenanceID, provenance))
		require.NoError(t, generator.DeleteCert(ctx, tenantLoginCAIntentID))
	}}
	adopter := xkms.NewTenantScopedBackend(adopterBase, "tenant-a")

	require.NoError(t, adoptTenantLoginCAKey(ctx, adopter, "tenant-a", attrs))
	require.NotNil(t, provenance, "the adoption never reached the end of its wait")
	saved, err := generator.GetCert(ctx, tenantLoginCAProvenanceID)
	require.NoError(t, err)
	assert.True(t, provenance.Equal(saved), "the adopter replaced the generating pass's provenance")
	assert.True(t, tenantLoginCACertValid(ctx, generator, signer.Public()), "the adopter left no certificate over the key")
}

// A key with neither provenance nor a provisioning intent was not made by
// this path: adoption refuses it as a collision once its wait ends.
func TestTenantCAKeyFactory_AdoptionRefusesKeyWithoutProvenance(t *testing.T) {
	shortTenantLoginCAProvenanceWait(t)
	ctx := context.Background()
	base, _ := sharedTenantCABackends(t)
	attrs, _ := adoptedTenantLoginCAKey(t, base, false)
	scoped := xkms.NewTenantScopedBackend(base, "tenant-a")

	require.ErrorIs(t, adoptTenantLoginCAKey(ctx, scoped, "tenant-a", attrs), errTenantLoginCAKeyCollision)
	exists, err := scoped.CertExists(ctx, tenantLoginCAProvenanceID)
	require.NoError(t, err)
	assert.False(t, exists, "a refused adoption recorded provenance")
	exists, err = scoped.CertExists(ctx, tenantLoginCAKeyCN)
	require.NoError(t, err)
	assert.False(t, exists, "a refused adoption published a certificate")
}

// A key another pass is storing is listed before its metadata record is
// written: the listing then parses the tenant as a partition, attributes that
// name no key. The lookup resolves the stored key instead, so a losing
// factory never reports "key not found" for the key the winner made (#3290).
func TestTenantCAKeyFactory_KeyListedBeforeItsRecordResolves(t *testing.T) {
	ctx := context.Background()
	keys := storage.New()
	provider, err := software.NewBackend(&software.Config{KeyStorage: keys})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = base.Close() })
	scoped := xkms.NewTenantScopedBackend(base, "tenant-a")
	made, err := scoped.GenerateECDSA(ctx, tenantLoginCAKeyGenAttrs("tenant-a"))
	require.NoError(t, err)

	// The window between the key's store and its record's.
	records, err := keys.List(ctx, "meta/")
	require.NoError(t, err)
	require.NotEmpty(t, records, "the provider wrote no metadata record")
	for _, record := range records {
		require.NoError(t, keys.Delete(ctx, record))
	}

	attrs, err := tenantLoginCAKeyAttrs(ctx, base, "tenant-a")
	require.NoError(t, err)
	signer, err := scoped.Signer(ctx, attrs)
	require.NoError(t, err, "the lookup returned attributes that name no key")
	pub, ok := made.(crypto.Signer)
	require.True(t, ok, "the generated key is no signer")
	assert.True(t, pub.Public().(*ecdsa.PublicKey).Equal(signer.Public()))
}

// A pass whose lease is lost while its generate runs reports the loss: the
// next holder adopts the key it made, and makes no second one.
func TestTenantCAKeyFactory_LostLeaseDuringGenerateMakesOneKey(t *testing.T) {
	ctx := context.Background()
	shortTenantLoginCALockTTL(t)
	baseA, baseB := sharedTenantCABackends(t)
	claims := storage.New()
	leases := leaselocktest.New()
	nodeB := &stalledGenerateBackend{Backend: baseB}
	b := newTenantCAKeyFactory()
	require.NoError(t, b.Bind(nodeB, claims, leases))
	a := newTenantCAKeyFactory()
	nodeA := &stalledGenerateBackend{Backend: baseA}
	nodeA.pause = func() {
		// A's node is partitioned from the lease service mid-generate.
		leases.Kill(a.locks.Key("tenant-a"))
		require.Eventually(t, func() bool { return !leases.Held(a.locks.Key("tenant-a")) }, 5*time.Second, 5*time.Millisecond)
	}
	require.NoError(t, a.Bind(nodeA, claims, leases))

	require.ErrorIs(t, a.EnsureTenant(ctx, "tenant-a"), leaselock.ErrLost)
	require.NoError(t, b.EnsureTenant(ctx, "tenant-a"))
	assert.EqualValues(t, 1, nodeA.generated.Load())
	assert.Zero(t, nodeB.generated.Load(), "the next holder made a second key beside the lost holder's")
}

// A pass whose lease is lost while its generate stalls, and whose generate
// then collides with the key the next holder made, reports the loss: it
// never adopts the collision as its own success.
func TestTenantCAKeyFactory_LostLeaseGenerateCollisionReportsLoss(t *testing.T) {
	ctx := context.Background()
	shortTenantLoginCALockTTL(t)
	baseA, baseB := sharedTenantCABackends(t)
	claims := storage.New()
	leases := leaselocktest.New()
	nodeB := &stalledGenerateBackend{Backend: baseB}
	b := newTenantCAKeyFactory()
	require.NoError(t, b.Bind(nodeB, claims, leases))
	a := newTenantCAKeyFactory()
	nodeA := &stalledGenerateBackend{Backend: baseA}
	var bErr error
	nodeA.pause = func() {
		// A stalls past its lease; B takes the lock and provisions the
		// tenant before A's generate resumes.
		leases.Kill(a.locks.Key("tenant-a"))
		require.Eventually(t, func() bool { return !leases.Held(a.locks.Key("tenant-a")) }, 5*time.Second, 5*time.Millisecond)
		bErr = b.EnsureTenant(ctx, "tenant-a")
	}
	require.NoError(t, a.Bind(nodeA, claims, leases))

	require.ErrorIs(t, a.EnsureTenant(ctx, "tenant-a"), leaselock.ErrLost, "an expired holder adopted a generate collision")
	require.NoError(t, bErr)
	assert.EqualValues(t, 1, nodeB.generated.Load())
}

// Removing a tenant releases its claim, so the tenant can be provisioned
// again.
func TestTenantCAKeyFactory_RemoveTenantTombstonesClaim(t *testing.T) {
	ctx := context.Background()
	f, base := newTenantCAKeyTestFactory(t, "tenant-a")
	before, _ := tenantLoginCA(t, f, "tenant-a")

	require.NoError(t, f.RemoveTenant(ctx, "tenant-a"))
	held, err := f.claims.Get(ctx, tenantLoginCAClaimKey("tenant-a"))
	require.NoError(t, err)
	assert.True(t, tenantLoginCAClaimIsRemoved(held), "teardown leaves a tombstone, not an empty claim")
	require.NoError(t, f.RemoveTenant(ctx, "tenant-a"), "a second teardown is not an error")

	require.ErrorIs(t, f.EnsureTenant(ctx, "tenant-a"), errTenantLoginCARemoved, "a late pass must not provision a removed tenant")
	assertNoTenantLoginCA(t, base, "tenant-a")

	// A tenant created again under the ID is revived and provisioned anew.
	require.NoError(t, f.ReviveTenant(ctx, "tenant-a"))
	require.NoError(t, f.EnsureTenant(ctx, "tenant-a"))
	after, _ := tenantLoginCA(t, f, "tenant-a")
	assert.False(t, before.(*ecdsa.PublicKey).Equal(after), "a removed tenant gets a new login CA key")
}

// assertNoTenantLoginCA fails unless the tenant has no login CA key and none
// of its certificate, provenance or intent records.
func assertNoTenantLoginCA(t *testing.T, base xkms.Backend, tenantID string) {
	t.Helper()
	ctx := context.Background()
	_, err := tenantLoginCAKeyAttrs(ctx, base, tenantID)
	require.ErrorIs(t, err, errTenantLoginCAKeyNotFound, "a login CA key outlived teardown")
	scoped := xkms.NewTenantScopedBackend(base, tenantID)
	for _, certID := range []string{tenantLoginCAKeyCN, tenantLoginCAProvenanceID, tenantLoginCAIntentID} {
		exists, err := scoped.CertExists(ctx, certID)
		require.NoError(t, err)
		assert.False(t, exists, "%s outlived teardown", certID)
	}
}

// pausingProvenanceBackend runs pause once, right before the provenance
// record of a provisioning pass is saved: after the key exists, before the
// pass's last writes.
type pausingProvenanceBackend struct {
	xkms.Backend
	pause func()
	once  sync.Once
}

func (b *pausingProvenanceBackend) SaveCert(ctx context.Context, keyID string, cert *x509.Certificate) error {
	if strings.HasSuffix(keyID, tenantLoginCAProvenanceID) {
		b.once.Do(b.pause)
	}
	return b.Backend.SaveCert(ctx, keyID, cert)
}

func TestTenantCAKeyFactory_TeardownFencesLateProvisioningWrites(t *testing.T) {
	ctx := context.Background()
	baseA, baseB := sharedTenantCABackends(t)
	claims := storage.New() // shared by the nodes, as the server's shared storage is
	leases := leaselocktest.New()
	shortTenantLoginCALockTTL(t)
	b := newTenantCAKeyFactory()
	require.NoError(t, b.Bind(baseB, claims, leases))
	var removeErr error
	nodeA := &pausingProvenanceBackend{Backend: baseA}
	a := newTenantCAKeyFactory()
	// Node B tears the tenant down while node A's pass has made the key and
	// is about to save its provenance and certificate: A stalled past its
	// lease, so B takes the lock.
	nodeA.pause = func() {
		leases.Kill(a.locks.Key("tenant-a"))
		removeErr = b.RemoveTenant(ctx, "tenant-a")
	}
	require.NoError(t, a.Bind(nodeA, claims, leases))

	require.ErrorIs(t, a.EnsureTenant(ctx, "tenant-a"), errTenantLoginCARemoved, "a pass that raced teardown must report the removal")
	require.NoError(t, removeErr)
	assertNoTenantLoginCA(t, baseB, "tenant-a")

	require.ErrorIs(t, b.EnsureTenant(ctx, "tenant-a"), errTenantLoginCARemoved, "no pass provisions a torn-down tenant")
	assertNoTenantLoginCA(t, baseB, "tenant-a")
}

// A pass paused before its provenance write resumes after the tenant was
// removed, revived and provisioned again: it reports the removal, and the
// revived tenant keeps a provenance and certificate over its own key.
func TestTenantCAKeyFactory_TeardownFencesLateWritesAcrossRevive(t *testing.T) {
	ctx := context.Background()
	baseA, baseB := sharedTenantCABackends(t)
	claims := storage.New()
	leases := leaselocktest.New()
	shortTenantLoginCALockTTL(t)
	b := newTenantCAKeyFactory()
	require.NoError(t, b.Bind(baseB, claims, leases))
	var removeErr, reviveErr, reprovisionErr error
	nodeA := &pausingProvenanceBackend{Backend: baseA}
	a := newTenantCAKeyFactory()
	nodeA.pause = func() {
		// A stalled past its lease.
		leases.Kill(a.locks.Key("tenant-a"))
		removeErr = b.RemoveTenant(ctx, "tenant-a")
		reviveErr = b.ReviveTenant(ctx, "tenant-a")
		reprovisionErr = b.EnsureTenant(ctx, "tenant-a")
	}
	require.NoError(t, a.Bind(nodeA, claims, leases))

	require.ErrorIs(t, a.EnsureTenant(ctx, "tenant-a"), errTenantLoginCARemoved, "a pass of the removed tenant must not report success")
	require.NoError(t, removeErr)
	require.NoError(t, reviveErr)
	require.NoError(t, reprovisionErr)

	attrs, err := tenantLoginCAKeyAttrs(ctx, baseB, "tenant-a")
	require.NoError(t, err)
	scoped := xkms.NewTenantScopedBackend(baseB, "tenant-a")
	signer, err := scoped.Signer(ctx, attrs)
	require.NoError(t, err)
	require.True(t, tenantLoginCAKeyProvisioned(ctx, scoped, signer.Public()), "the revived tenant's provenance must be over its own key")
	require.True(t, tenantLoginCACertValid(ctx, scoped, signer.Public()), "the revived tenant's certificate must be over its own key")
	require.NoError(t, b.EnsureTenant(ctx, "tenant-a"), "the revived tenant stays provisioned")
}

// pausingLoginCACertBackend runs pause once, inside the first save of the
// tenant login CA certificate itself (not its provenance or intent), that is
// after the pass passed its fence check.
type pausingLoginCACertBackend struct {
	xkms.Backend
	pause func()
	once  sync.Once
}

func (b *pausingLoginCACertBackend) SaveCert(ctx context.Context, keyID string, cert *x509.Certificate) error {
	if strings.HasSuffix(keyID, tenantLoginCAKeyCN) {
		b.once.Do(b.pause)
	}
	return b.Backend.SaveCert(ctx, keyID, cert)
}

func TestTenantCAKeyFactory_LateLoginCACertSaveAfterReviveRestoresPublished(t *testing.T) {
	ctx := context.Background()
	baseA, baseB := sharedTenantCABackends(t)
	claims := storage.New()
	leases := leaselocktest.New()
	shortTenantLoginCALockTTL(t)
	b := newTenantCAKeyFactory()
	require.NoError(t, b.Bind(baseB, claims, leases))
	var removeErr, reviveErr, reprovisionErr error
	var revivedDER []byte
	nodeA := &pausingLoginCACertBackend{Backend: baseA}
	a := newTenantCAKeyFactory()
	nodeA.pause = func() {
		// A stalled past its lease.
		leases.Kill(a.locks.Key("tenant-a"))
		removeErr = b.RemoveTenant(ctx, "tenant-a")
		reviveErr = b.ReviveTenant(ctx, "tenant-a")
		reprovisionErr = b.EnsureTenant(ctx, "tenant-a")
		if cert, err := xkms.NewTenantScopedBackend(baseB, "tenant-a").GetCert(ctx, tenantLoginCAKeyCN); err == nil {
			revivedDER = cert.Raw
		}
	}
	require.NoError(t, a.Bind(nodeA, claims, leases))

	require.ErrorIs(t, a.EnsureTenant(ctx, "tenant-a"), errTenantLoginCARemoved, "a pass of the removed tenant must not report success")
	require.NoError(t, removeErr)
	require.NoError(t, reviveErr)
	require.NoError(t, reprovisionErr)
	require.NotEmpty(t, revivedDER, "the revived generation must have saved its certificate")

	published, err := claims.Get(ctx, tenantLoginCACertPublishKey("tenant-a"))
	require.NoError(t, err)
	require.Equal(t, revivedDER, published, "the revived generation's stored certificate is the published one")

	stored, err := xkms.NewTenantScopedBackend(baseB, "tenant-a").GetCert(ctx, tenantLoginCAKeyCN)
	require.NoError(t, err)
	require.Equal(t, published, stored.Raw, "repair must restore the published certificate byte for byte, not sign a new one")
	require.NoError(t, b.EnsureTenant(ctx, "tenant-a"), "the revived tenant stays provisioned")
	stored, err = xkms.NewTenantScopedBackend(baseB, "tenant-a").GetCert(ctx, tenantLoginCAKeyCN)
	require.NoError(t, err)
	require.Equal(t, published, stored.Raw)
}

// A stale pass whose late SaveCert lands after its fence check but stops
// before its compensating repair leaves a cert over its old key beside the
// live key's provenance. The provider read path must not serve that pair: it
// restores the published certificate over the live key.
func TestTenantCAKeyFactory_ProviderRepairsSavedLoginCACertNotOverLiveKey(t *testing.T) {
	ctx := context.Background()
	f, base := newTenantCAKeyTestFactory(t, "tenant-a")
	scoped := xkms.NewTenantScopedBackend(base, "tenant-a")

	stale, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	staleCert, err := selfSignTenantLoginCA("tenant-a", stale)
	require.NoError(t, err)
	require.NoError(t, scoped.SaveCert(ctx, tenantLoginCAKeyCN, staleCert))

	p, err := f.ProviderForTenant("tenant-a")
	require.NoError(t, err)
	signer, err := p.Signer(ctx)
	require.NoError(t, err)
	cert, err := p.Certificate(ctx)
	require.NoError(t, err)

	claims, err := f.claimStorage()
	require.NoError(t, err)
	published, err := claims.Get(ctx, tenantLoginCACertPublishKey("tenant-a"))
	require.NoError(t, err)
	require.Equal(t, published, cert.Raw, "the served login CA must be the published certificate")
	require.True(t, signer.Public().(*ecdsa.PublicKey).Equal(cert.PublicKey), "the served login CA must be over the live signer's key")
}

// A pass whose generation moved before a write refuses the write.
func TestTenantLoginCAFenceWrite_RefusesAfterRevive(t *testing.T) {
	ctx := context.Background()
	f := newTenantCAKeyFactory()
	_, base := sharedTenantCABackends(t)
	claims := storage.New()
	require.NoError(t, f.Bind(base, claims, nil))
	gen, err := f.tenantLoginCAGeneration(ctx, "tenant-a")
	require.NoError(t, err)
	fence := &tenantLoginCAFence{check: func(ctx context.Context) error {
		return f.checkTenantLoginCAGeneration(ctx, "tenant-a", gen)
	}}
	fenced := context.WithValue(ctx, tenantLoginCAFenceKey{}, fence)
	require.NoError(t, tenantLoginCAFenceWrite(fenced))
	require.NoError(t, f.RemoveTenant(ctx, "tenant-a"))
	require.NoError(t, f.ReviveTenant(ctx, "tenant-a"))
	require.ErrorIs(t, tenantLoginCAFenceWrite(fenced), errTenantLoginCARemoved)
}

// Teardown takes the tenant's lock, so it waits for a generate in flight on
// another node and then removes the key that generate made.
func TestTenantCAKeyFactory_TeardownWaitsForGenerateInFlight(t *testing.T) {
	ctx := context.Background()
	baseA, baseB := sharedTenantCABackends(t)
	claims := storage.New()
	leases := leaselocktest.New()
	b := newTenantCAKeyFactory()
	require.NoError(t, b.Bind(baseB, claims, leases))
	var removeErr error
	removed := make(chan struct{})
	nodeA := &stalledGenerateBackend{Backend: baseA}
	nodeA.pause = func() {
		go func() {
			defer close(removed)
			removeErr = b.RemoveTenant(ctx, "tenant-a")
		}()
		select {
		case <-removed:
			t.Error("teardown ran while a generate was in flight")
		case <-time.After(200 * time.Millisecond):
		}
	}
	a := newTenantCAKeyFactory()
	require.NoError(t, a.Bind(nodeA, claims, leases))

	// Teardown takes the lock as soon as the pass releases it, so it may
	// finish before the pass's own final check: the pass then reports the
	// removal instead of success.
	if err := a.EnsureTenant(ctx, "tenant-a"); err != nil {
		require.ErrorIs(t, err, errTenantLoginCARemoved)
	}
	<-removed
	require.NoError(t, removeErr, "teardown proceeds once the generate returned")
	assert.EqualValues(t, 1, nodeA.generated.Load())
	assertNoTenantLoginCA(t, baseB, "tenant-a")
	require.ErrorIs(t, a.EnsureTenant(ctx, "tenant-a"), errTenantLoginCARemoved)
}

func TestTenantCAKeyFactory_BindRequiresClaimStorage(t *testing.T) {
	_, base := newTenantCAKeyTestFactory(t)
	require.Error(t, newTenantCAKeyFactory().Bind(base, nil, nil))
}
