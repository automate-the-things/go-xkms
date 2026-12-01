package xkms

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// rotatorService returns a service with a key policy store, as a host
// running the rotator has.
func rotatorService(t *testing.T) *XKMSService {
	t.Helper()
	svc := setupDeriveService(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	return svc
}

// putRotation stores rot as the rotation policy of keyID in tenant.
func putRotation(t *testing.T, svc *XKMSService, tenant, keyID string, rot keypolicy.Rotation) {
	t.Helper()
	rec := keypolicy.Implicit(keyID, "software")
	rec.Rotation = &rot
	require.NoError(t, svc.KeyPolicyStore().Put(context.Background(), tenant, rec))
}

// rotationOf returns the stored rotation policy of keyID in tenant.
func rotationOf(t *testing.T, svc *XKMSService, tenant, keyID string) *keypolicy.Rotation {
	t.Helper()
	rec, found, err := svc.KeyPolicyStore().Load(context.Background(), tenant, "software", keyID)
	require.NoError(t, err)
	require.True(t, found)
	return rec.Rotation
}

// versionOf returns the current version of keyID in tenant.
func versionOf(t *testing.T, svc *XKMSService, tenant, keyID string) uint32 {
	t.Helper()
	got, err := svc.GetKey(ctxFor(tenant), "software", keyID)
	require.NoError(t, err)
	return got.KeyVersion
}

func autoRotate(next int64) keypolicy.Rotation {
	return keypolicy.Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: next}
}

// TestKeyRotatorTick_RotatesDueKeys proves a tick rotates every key whose
// AutoRotate policy is due, moves its next rotation one interval past now,
// leaves keys not due, without AutoRotate or with a disabled policy alone,
// and that a second tick at the same instant rotates nothing.
func TestKeyRotatorTick_RotatesDueKeys(t *testing.T) {
	svc := rotatorService(t)
	now := time.Unix(1_900_000_000, 0)
	for _, id := range []string{"due", "later", "manual", "off"} {
		genKey(t, svc, "", id, "ecdsa", 0)
	}
	putRotation(t, svc, "", "due", autoRotate(now.Unix()-1))
	putRotation(t, svc, "", "later", autoRotate(now.Unix()+60))
	manual := autoRotate(now.Unix() - 1)
	manual.AutoRotate = false
	putRotation(t, svc, "", "manual", manual)
	off := autoRotate(now.Unix() - 1)
	off.Enabled = false
	putRotation(t, svc, "", "off", off)

	tick, err := NewKeyRotator(svc).Tick(context.Background(), now)
	require.NoError(t, err)
	assert.Equal(t, 1, tick.Rotated)
	assert.Zero(t, tick.Skipped)
	assert.Zero(t, tick.Failed)
	require.Len(t, tick.Results, 1)
	assert.Equal(t, KeyRotatorResult{
		KeyRotationResult: transport.KeyRotationResult{Backend: "software", KeyID: "due", State: transport.KeyRotationRotated, KeyVersion: 2},
	}, tick.Results[0])

	assert.Equal(t, uint32(2), versionOf(t, svc, "", "due"))
	assert.Equal(t, now.Unix()+3600, rotationOf(t, svc, "", "due").NextRotation)
	for _, id := range []string{"later", "manual", "off"} {
		assert.Equal(t, uint32(1), versionOf(t, svc, "", id), id)
	}

	again, err := NewKeyRotator(svc).Tick(context.Background(), now)
	require.NoError(t, err)
	assert.Empty(t, again.Results, "a rotated key is not due again until its next rotation")
}

// TestKeyRotatorTick_SkipsPinnedAndCertifiedKeys proves a due key that is
// pinned by exact name or has a certificate is skipped with its reason and
// keeps its version.
func TestKeyRotatorTick_SkipsPinnedAndCertifiedKeys(t *testing.T) {
	svc := rotatorService(t)
	now := time.Unix(1_900_000_000, 0)
	genKey(t, svc, "", seal.SealKeyCN, "ecdsa", 0)
	genKey(t, svc, "", "tls", "ecdsa", 0)
	saveCert(t, svc, "tls")
	putRotation(t, svc, "", seal.SealKeyCN, autoRotate(now.Unix()))
	putRotation(t, svc, "", "tls", autoRotate(now.Unix()))

	tick, err := NewKeyRotator(svc).Tick(context.Background(), now)
	require.NoError(t, err)
	assert.Zero(t, tick.Rotated)
	assert.Equal(t, 2, tick.Skipped)
	byKey := map[string]KeyRotatorResult{}
	for _, r := range tick.Results {
		byKey[r.KeyID] = r
	}
	assert.Equal(t, transport.KeyRotationSkipped, byKey[seal.SealKeyCN].State)
	assert.Equal(t, SkipReasonBarrierSealKey, byKey[seal.SealKeyCN].Reason)
	assert.Equal(t, transport.KeyRotationSkipped, byKey["tls"].State)
	assert.Equal(t, SkipReasonCertificate, byKey["tls"].Reason)
	assert.Equal(t, uint32(1), versionOf(t, svc, "", "tls"))
	assert.Equal(t, uint32(1), versionOf(t, svc, "", seal.SealKeyCN))
}

// TestKeyRotatorTick_RetiresVersionsBeyondRetainVersions proves a rotation
// keeps the newest RetainVersions versions, the new current one among them,
// and retires the rest.
func TestKeyRotatorTick_RetiresVersionsBeyondRetainVersions(t *testing.T) {
	svc := rotatorService(t)
	now := time.Unix(1_900_000_000, 0)
	genKey(t, svc, "", "k", "ecdsa", 0)
	rotate(t, svc, "", "k")
	rotate(t, svc, "", "k")
	rot := autoRotate(now.Unix())
	rot.RetainVersions = 2
	putRotation(t, svc, "", "k", rot)

	tick, err := NewKeyRotator(svc).Tick(context.Background(), now)
	require.NoError(t, err)
	assert.Equal(t, 1, tick.Rotated)
	require.Len(t, tick.Results, 1)
	assert.Equal(t, []uint32{1, 2}, tick.Results[0].Retired)

	listed, err := svc.ListKeyVersions(context.Background(), &transport.ListKeyVersionsRequest{Backend: "software", KeyID: "k"})
	require.NoError(t, err)
	assert.Equal(t, uint32(4), listed.CurrentVersion)
	states := map[uint32]string{}
	for _, v := range listed.Versions {
		states[v.Version] = string(v.State)
	}
	assert.Equal(t, map[uint32]string{
		1: string(transport.KeyVersionRetired),
		2: string(transport.KeyVersionRetired),
		3: string(transport.KeyVersionEnabled),
		4: string(transport.KeyVersionEnabled),
	}, states)
}

// failingDeleteBackend fails DeleteKey for the backend key named failCN
// while fail is set.
type failingDeleteBackend struct {
	Backend
	failCN string
	fail   bool
}

func (b *failingDeleteBackend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if b.fail && attrs != nil && attrs.CN == b.failCN {
		return errors.New("delete failed")
	}
	return b.Backend.DeleteKey(ctx, attrs)
}

// rotatorServiceWith is rotatorService with the software backend wrapped.
func rotatorServiceWith(t *testing.T, wrap func(Backend) Backend) *XKMSService {
	t.Helper()
	Reset()
	t.Cleanup(Reset)
	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	provider, err := factory(map[string]interface{}{"key_dir": "memory"})
	require.NoError(t, err)
	b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, Initialize(&ServiceConfig{Backends: map[string]Backend{"software": wrap(b)}, DefaultBackend: "software"}))
	svc, err := Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	return svc
}

// versionStates returns the state of each version of the system key keyID.
func versionStates(t *testing.T, svc *XKMSService, keyID string) map[uint32]string {
	t.Helper()
	listed, err := svc.ListKeyVersions(context.Background(), &transport.ListKeyVersionsRequest{Backend: "software", KeyID: keyID})
	require.NoError(t, err)
	states := map[uint32]string{}
	for _, v := range listed.Versions {
		states[v.Version] = string(v.State)
	}
	return states
}

// TestKeyRotatorTick_RetirementFailureKeepsCompletedRetirements proves a
// failed deletion keeps the retirements before it, and a later tick finishes
// the retention although no rotation is due.
func TestKeyRotatorTick_RetirementFailureKeepsCompletedRetirements(t *testing.T) {
	failing := &failingDeleteBackend{failCN: "k--v2", fail: true}
	svc := rotatorServiceWith(t, func(b Backend) Backend { failing.Backend = b; return failing })
	now := time.Unix(1_900_000_000, 0)
	genKey(t, svc, "", "k", "ecdsa", 0)
	rotate(t, svc, "", "k")
	rotate(t, svc, "", "k")
	rot := autoRotate(now.Unix())
	rot.RetainVersions = 1
	putRotation(t, svc, "", "k", rot)

	tick, err := NewKeyRotator(svc).Tick(context.Background(), now)
	require.NoError(t, err)
	require.Len(t, tick.Results, 1)
	assert.Equal(t, transport.KeyRotationRotated, tick.Results[0].State)
	assert.Equal(t, []uint32{1}, tick.Results[0].Retired)
	assert.NotEmpty(t, tick.Results[0].Error)
	assert.Equal(t, map[uint32]string{
		1: string(transport.KeyVersionRetired),
		2: string(transport.KeyVersionEnabled),
		3: string(transport.KeyVersionEnabled),
		4: string(transport.KeyVersionEnabled),
	}, versionStates(t, svc, "k"))

	failing.fail = false
	tick, err = NewKeyRotator(svc).Tick(context.Background(), now.Add(time.Minute))
	require.NoError(t, err)
	require.Len(t, tick.Results, 1)
	assert.Empty(t, tick.Results[0].Error)
	assert.Equal(t, []uint32{2, 3}, tick.Results[0].Retired)
	assert.Equal(t, 0, tick.Rotated)
	assert.Equal(t, uint32(4), versionOf(t, svc, "", "k"))
	assert.Equal(t, map[uint32]string{
		1: string(transport.KeyVersionRetired),
		2: string(transport.KeyVersionRetired),
		3: string(transport.KeyVersionRetired),
		4: string(transport.KeyVersionEnabled),
	}, versionStates(t, svc, "k"))
}

// unavailableBackend fails every listing.
type unavailableBackend struct{ Backend }

func (unavailableBackend) ListKeys(context.Context) ([]*types.KeyAttributes, error) {
	return nil, errors.New("backend unavailable")
}

// TestKeyRotatorTick_UnavailableBackendLeavesOthersRotating proves a backend
// that cannot be listed is reported while due keys of healthy backends rotate.
func TestKeyRotatorTick_UnavailableBackendLeavesOthersRotating(t *testing.T) {
	svc := rotatorService(t)
	healthy, err := svc.LookupBackend("software")
	require.NoError(t, err)
	require.NoError(t, Initialize(&ServiceConfig{
		Backends:       map[string]Backend{"software": healthy, "aaa-broken": unavailableBackend{healthy}},
		DefaultBackend: "software",
	}))
	svc, err = Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	now := time.Unix(1_900_000_000, 0)
	genKey(t, svc, "", "k", "ecdsa", 0)
	putRotation(t, svc, "", "k", autoRotate(now.Unix()))

	tick, err := NewKeyRotator(svc).Tick(context.Background(), now)
	require.NoError(t, err)
	assert.Equal(t, 1, tick.Rotated)
	assert.Equal(t, 1, tick.Failed)
	var failed []string
	for _, r := range tick.Results {
		if r.State == transport.KeyRotationFailed {
			failed = append(failed, r.Backend)
			assert.Contains(t, r.Error, "backend unavailable")
		}
	}
	assert.Equal(t, []string{"aaa-broken"}, failed)
	assert.Equal(t, uint32(2), versionOf(t, svc, "", "k"))
}

// TestKeyRotatorTick_TenantKeys proves a tick reaches every tenant's due
// keys and rotates each in its own tenant.
func TestKeyRotatorTick_TenantKeys(t *testing.T) {
	svc := rotatorService(t)
	now := time.Unix(1_900_000_000, 0)
	genKey(t, svc, "acme", "k", "ecdsa", 0)
	genKey(t, svc, "globex", "k", "ecdsa", 0)
	putRotation(t, svc, "acme", "k", autoRotate(now.Unix()))

	tick, err := NewKeyRotator(svc).Tick(context.Background(), now)
	require.NoError(t, err)
	require.Len(t, tick.Results, 1)
	assert.Equal(t, "acme", tick.Results[0].TenantID)
	assert.Equal(t, transport.KeyRotationRotated, tick.Results[0].State)
	assert.Equal(t, uint32(2), versionOf(t, svc, "acme", "k"))
	assert.Equal(t, uint32(1), versionOf(t, svc, "globex", "k"), "another tenant's key is untouched")
}

// TestKeyRotatorTick_SystemPolicyKeepsToSystemKey proves a system-tenant
// policy rotates and retires the system key even when tenant keys share its ID.
func TestKeyRotatorTick_SystemPolicyKeepsToSystemKey(t *testing.T) {
	for _, tenant := range []string{"aaa", "zzz"} {
		t.Run(tenant, func(t *testing.T) {
			svc := rotatorService(t)
			now := time.Unix(1_900_000_000, 0)
			genKey(t, svc, tenant, "k", "ecdsa", 0)
			genKey(t, svc, "", "k", "ecdsa", 0)
			rotate(t, svc, tenant, "k")
			rot := autoRotate(now.Unix())
			rot.RetainVersions = 1
			putRotation(t, svc, "", "k", rot)

			tick, err := NewKeyRotator(svc).Tick(context.Background(), now)
			require.NoError(t, err)
			require.Len(t, tick.Results, 1)
			assert.Equal(t, transport.KeyRotationRotated, tick.Results[0].State, tick.Results[0].Error)
			assert.Equal(t, []uint32{1}, tick.Results[0].Retired)
			assert.Equal(t, uint32(2), versionOf(t, svc, "", "k"))
			assert.Equal(t, uint32(2), versionOf(t, svc, tenant, "k"), "the tenant key is untouched")
			listed, err := svc.ListKeyVersions(ctxFor(tenant), &transport.ListKeyVersionsRequest{Backend: "software", KeyID: "k", TenantID: tenant})
			require.NoError(t, err)
			for _, v := range listed.Versions {
				assert.Equal(t, string(transport.KeyVersionEnabled), string(v.State), "tenant version %d", v.Version)
			}
		})
	}
}

// TestKeyRotatorTick_ConcurrentTicksRotateOnce proves ticks running at once
// for the same instant rotate a due key once between them.
func TestKeyRotatorTick_ConcurrentTicksRotateOnce(t *testing.T) {
	svc := rotatorService(t)
	now := time.Unix(1_900_000_000, 0)
	genKey(t, svc, "", "k", "ed25519", 0)
	putRotation(t, svc, "", "k", autoRotate(now.Unix()))

	const ticks = 5
	rotated := make(chan int, ticks)
	errs := make(chan error, ticks)
	var wg sync.WaitGroup
	for range ticks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tick, err := NewKeyRotator(svc).Tick(context.Background(), now)
			if err != nil {
				errs <- err
				return
			}
			rotated <- tick.Rotated
		}()
	}
	wg.Wait()
	close(rotated)
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	total := 0
	for n := range rotated {
		total += n
	}
	assert.Equal(t, 1, total)
	assert.Equal(t, uint32(2), versionOf(t, svc, "", "k"))
}

// TestKeyRotatorTick_NeedsPolicyStore proves a tick without a key policy
// store is refused.
func TestKeyRotatorTick_NeedsPolicyStore(t *testing.T) {
	svc := setupDeriveService(t)
	_, err := NewKeyRotator(svc).Tick(context.Background(), time.Now())
	assert.ErrorIs(t, err, ErrKeyPoliciesNotConfigured)
}
