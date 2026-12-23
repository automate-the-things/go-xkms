package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// retainingKeyProvider is a key provider that behaves like Cloud KMS:
// DeleteKey destroys the key's version but the key resource stays listed, has
// no usable version, and its name cannot be created again; the provider's
// RotateKey gives it a fresh version. It sits under the real composite
// backend xkms.New returns, whose own RotateKey deletes and generates the
// name again, so the tests drive the stack a cloud-backed node runs.
type retainingKeyProvider struct {
	types.KeyProvider
	mu        sync.Mutex
	destroyed map[string]bool
	// failListAfterDelete makes the first ListKeys after a delete fail,
	// standing in for a crash between the destruction and the retired
	// marker.
	failListAfterDelete bool
	listArmed           bool
}

var errRetainedListOutage = errors.New("retained key fake: list outage")

func (p *retainingKeyProvider) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	p.mu.Lock()
	armed := p.listArmed
	p.listArmed = false
	p.mu.Unlock()
	if armed {
		return nil, errRetainedListOutage
	}
	return p.KeyProvider.ListKeys(ctx)
}

var errRetainedNoUsableVersion = errors.New("crypto key has no enabled version")

func (p *retainingKeyProvider) isDestroyed(cn string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.destroyed[cn]
}

func (p *retainingKeyProvider) DeleteKey(_ context.Context, attrs *types.KeyAttributes) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.destroyed[attrs.CN] {
		// Cloud KMS keeps the resource but has no version left to destroy.
		return backenderr.ErrKeyDestroyed
	}
	if p.destroyed == nil {
		p.destroyed = map[string]bool{}
	}
	p.destroyed[attrs.CN] = true
	p.listArmed = p.failListAfterDelete
	return nil
}

func (p *retainingKeyProvider) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if p.isDestroyed(attrs.CN) {
		return nil, backend.ErrKeyAlreadyExists
	}
	return p.KeyProvider.GenerateKey(ctx, attrs)
}

func (p *retainingKeyProvider) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if err := p.KeyProvider.RotateKey(ctx, attrs); err != nil {
		return err
	}
	p.mu.Lock()
	delete(p.destroyed, attrs.CN)
	p.mu.Unlock()
	return nil
}

func (p *retainingKeyProvider) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if p.isDestroyed(attrs.CN) {
		return nil, errRetainedNoUsableVersion
	}
	return p.KeyProvider.GetKey(ctx, attrs)
}

func (p *retainingKeyProvider) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if p.isDestroyed(attrs.CN) {
		return nil, errRetainedNoUsableVersion
	}
	return p.KeyProvider.Signer(ctx, attrs)
}

// newRetainingCompositeBackend is the composite backend xkms.New builds over
// a retainingKeyProvider.
func newRetainingCompositeBackend(t *testing.T) xkms.Backend {
	t.Helper()
	base, _ := newRetainingCompositeBackendWith(t)
	return base
}

func newRetainingCompositeBackendWith(t *testing.T) (xkms.Backend, *retainingKeyProvider) {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	retaining := &retainingKeyProvider{KeyProvider: provider}
	base, err := xkms.New(&xkms.BackendConfig{Backend: retaining, CertStorage: storage.New()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = base.Close() })
	return base, retaining
}

// failAfterKeyTenantCAKeys provisions the login CA key, then reports the
// provision failed, so the create rolls back over a key that exists.
type failAfterKeyTenantCAKeys struct {
	*tenantCAKeyFactory
}

func (k failAfterKeyTenantCAKeys) EnsureTenant(ctx context.Context, tenantID string) error {
	if err := k.tenantCAKeyFactory.EnsureTenant(ctx, tenantID); err != nil {
		return err
	}
	return errors.New("provisioning failed after the key")
}

func newRetainingKeyServer(t *testing.T) (xkms.Backend, *tenantCAKeyFactory, *fakeTenantService) {
	t.Helper()
	base := newRetainingCompositeBackend(t)
	f := newTenantCAKeyFactory()
	native := &fakeTenantService{}
	s := &Server{
		config:       &config.Config{},
		tenantCAKeys: f,
		backends:     map[string]xkms.Backend{"software": base},
	}
	s.adoptTenantService(native)
	useTenantCAClaimStorage(s)
	require.NoError(t, s.provisionTenantCAKeys(context.Background()))
	return base, f, native
}

func requireUsableLoginCA(t *testing.T, f *tenantCAKeyFactory, tenantID string) {
	t.Helper()
	ctx := context.Background()
	prov, err := f.ProviderForTenant(tenantID)
	require.NoError(t, err)
	signer, err := prov.Signer(ctx)
	require.NoError(t, err, "the login CA of %s must have a usable key", tenantID)
	cert, err := prov.Certificate(ctx)
	require.NoError(t, err)
	require.True(t, signer.Public().(*ecdsa.PublicKey).Equal(cert.PublicKey))
}

// TestTenantLoginCA_RetryAfterRollbackWithRetainedKey retries a tenant ID
// whose rolled-back login CA key the backend keeps listed as destroyed.
func TestTenantLoginCA_RetryAfterRollbackWithRetainedKey(t *testing.T) {
	ctx := context.Background()
	_, f, native := newRetainingKeyServer(t)

	var provErr *tenantProvisionError
	_, err := newProvisioningTenantService(native, failAfterKeyTenantCAKeys{f}).CreateTenant(ctx, "tenant-g", "G", "", testutil.NoFirstAdmin())
	require.ErrorAs(t, err, &provErr)
	_, err = native.GetTenant(ctx, "tenant-g")
	require.Error(t, err, "the failed create must be rolled back")

	_, err = newProvisioningTenantService(native, f).CreateTenant(ctx, "tenant-g", "G", "", testutil.NoFirstAdmin())
	require.NoError(t, err, "a retry of the tenant ID must provision a fresh key")
	requireUsableLoginCA(t, f, "tenant-g")

	// A restart keeps the retried tenant's login CA usable.
	require.NoError(t, provisionTenantCAKeysWith(ctx, native, f))
	requireUsableLoginCA(t, f, "tenant-g")
}

// TestTenantLoginCA_ReclaimWithRetainedKeyDoesNotBlockBoot restarts after a
// native delete whose login CA key the backend keeps listed as destroyed.
func TestTenantLoginCA_ReclaimWithRetainedKeyDoesNotBlockBoot(t *testing.T) {
	ctx := context.Background()
	_, f, native := newRetainingKeyServer(t)

	_, err := newProvisioningTenantService(native, f).CreateTenant(ctx, "tenant-w", "W", "", testutil.NoFirstAdmin())
	require.NoError(t, err)
	requireUsableLoginCA(t, f, "tenant-w")
	require.NoError(t, native.DeleteTenant(ctx, "tenant-w"))

	// The first boot reclaims the key; the backend keeps it listed.
	require.NoError(t, provisionTenantCAKeysWith(ctx, native, f))
	// Later boots must not fail on the destroyed key.
	require.NoError(t, provisionTenantCAKeysWith(ctx, native, f))
	require.NoError(t, f.ReclaimWithdrawnTenants(ctx))

	// The ID can be used again.
	_, err = newProvisioningTenantService(native, f).CreateTenant(ctx, "tenant-w", "W2", "", testutil.NoFirstAdmin())
	require.NoError(t, err)
	requireUsableLoginCA(t, f, "tenant-w")
}

// A rollback whose key destruction succeeds but whose retired marker is not
// saved (a crash or listing error between the two) must resume on the next
// boot: the repeated delete finds the key already destroyed, and the
// recorded deletion lets cleanup finish instead of blocking every boot.
func TestTenantLoginCA_RestartBetweenDestroyAndRetiredMarker(t *testing.T) {
	ctx := context.Background()
	base, retaining := newRetainingCompositeBackendWith(t)
	f := newTenantCAKeyFactory()
	native := &fakeTenantService{}
	s := &Server{
		config:       &config.Config{},
		tenantCAKeys: f,
		backends:     map[string]xkms.Backend{"software": base},
	}
	s.adoptTenantService(native)
	useTenantCAClaimStorage(s)
	require.NoError(t, s.provisionTenantCAKeys(ctx))

	retaining.mu.Lock()
	retaining.failListAfterDelete = true
	retaining.mu.Unlock()
	_, err := newProvisioningTenantService(native, failAfterKeyTenantCAKeys{f}).CreateTenant(ctx, "tenant-r", "R", "", testutil.NoFirstAdmin())
	require.Error(t, err)
	retaining.mu.Lock()
	retaining.failListAfterDelete = false
	retaining.mu.Unlock()

	claims := f.boundClaims()
	retired, err := tenantLoginCAKeyRetired(ctx, claims, "tenant-r")
	require.NoError(t, err)
	require.False(t, retired, "the cut-short deletion saved no retired marker")
	_, err = claims.Get(ctx, tenantLoginCADeletingKey("tenant-r"))
	require.NoError(t, err, "the deletion must be recorded before the key is destroyed")

	// Restart: cleanup resumes and finishes the deletion.
	require.NoError(t, provisionTenantCAKeysWith(ctx, native, f))
	require.NoError(t, f.ReclaimWithdrawnTenants(ctx))
	retired, err = tenantLoginCAKeyRetired(ctx, claims, "tenant-r")
	require.NoError(t, err)
	require.True(t, retired, "the resumed deletion must save the retired marker")
	_, err = claims.Get(ctx, tenantLoginCADeletingKey("tenant-r"))
	require.ErrorIs(t, err, storage.ErrNotFound, "a finished deletion clears its record")
	require.NoError(t, provisionTenantCAKeysWith(ctx, native, f))

	_, err = newProvisioningTenantService(native, f).CreateTenant(ctx, "tenant-r", "R2", "", testutil.NoFirstAdmin())
	require.NoError(t, err)
	requireUsableLoginCA(t, f, "tenant-r")
}

// Without a recorded deletion, a backend's "already destroyed" answer is not
// taken as a finished deletion of the tenant's login CA key.
func TestDeleteTenantLoginCAKey_DestroyedWithoutRecordFails(t *testing.T) {
	ctx := context.Background()
	base, _ := newRetainingCompositeBackendWith(t)
	claims := storage.New()
	attrs := &types.KeyAttributes{CN: "unrecorded-key"}
	stub := &destroyedKeyBackend{Backend: base}

	err := deleteTenantLoginCAKey(ctx, claims, stub, "tenant-u", attrs)
	require.ErrorIs(t, err, backenderr.ErrKeyDestroyed)
	retired, err := tenantLoginCAKeyRetired(ctx, claims, "tenant-u")
	require.NoError(t, err)
	require.False(t, retired)

	// The same answer finishes a recorded deletion of that key.
	require.NoError(t, claims.Put(ctx, tenantLoginCADeletingKey("tenant-u"), []byte(attrs.CN)))
	require.NoError(t, deleteTenantLoginCAKey(ctx, claims, stub, "tenant-u", attrs))
	_, err = claims.Get(ctx, tenantLoginCADeletingKey("tenant-u"))
	require.ErrorIs(t, err, storage.ErrNotFound)
}

// destroyedKeyBackend answers every delete with backenderr.ErrKeyDestroyed.
type destroyedKeyBackend struct {
	xkms.Backend
}

func (b *destroyedKeyBackend) DeleteKey(context.Context, *types.KeyAttributes) error {
	return backenderr.ErrKeyDestroyed
}

// outageKeyBackend fails every Signer call while down is set.
type outageKeyBackend struct {
	xkms.Backend
	mu   sync.Mutex
	down bool
}

var errSignerOutage = errors.New("key service unavailable")

func (b *outageKeyBackend) setDown(down bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.down = down
}

func (b *outageKeyBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	b.mu.Lock()
	down := b.down
	b.mu.Unlock()
	if down {
		return nil, errSignerOutage
	}
	return b.Backend.Signer(ctx, attrs)
}

// TestTenantLoginCA_SignerOutageKeepsLiveKey fails the Signer of a live
// tenant's login CA key and checks the key and its claim are kept.
func TestTenantLoginCA_SignerOutageKeepsLiveKey(t *testing.T) {
	ctx := context.Background()
	base := &outageKeyBackend{Backend: newRetainingCompositeBackend(t)}
	f := newTenantCAKeyFactory()
	native := &fakeTenantService{}
	s := &Server{
		config:       &config.Config{},
		tenantCAKeys: f,
		backends:     map[string]xkms.Backend{"software": base},
	}
	s.adoptTenantService(native)
	useTenantCAClaimStorage(s)
	require.NoError(t, s.provisionTenantCAKeys(ctx))

	_, err := newProvisioningTenantService(native, f).CreateTenant(ctx, "tenant-s", "S", "", testutil.NoFirstAdmin())
	require.NoError(t, err)
	requireUsableLoginCA(t, f, "tenant-s")
	prov, err := f.ProviderForTenant("tenant-s")
	require.NoError(t, err)
	before, err := prov.Certificate(ctx)
	require.NoError(t, err)
	claims := f.boundClaims()

	base.setDown(true)
	require.ErrorIs(t, f.EnsureTenant(ctx, "tenant-s"), errSignerOutage)
	_ = provisionTenantCAKeysWith(ctx, native, f)
	require.NoError(t, f.ReclaimWithdrawnTenants(ctx))
	base.setDown(false)

	retired, err := tenantLoginCAKeyRetired(ctx, claims, "tenant-s")
	require.NoError(t, err)
	require.False(t, retired, "a Signer error must not retire a live key")
	removed, err := f.tenantLoginCARemoved(ctx, "tenant-s")
	require.NoError(t, err)
	require.False(t, removed, "a Signer error must not tombstone a live tenant")
	requireUsableLoginCA(t, f, "tenant-s")
	after, err := prov.Certificate(ctx)
	require.NoError(t, err)
	require.True(t, before.PublicKey.(*ecdsa.PublicKey).Equal(after.PublicKey), "the live key must be kept")
}
