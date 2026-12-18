package xkms

import (
	"context"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keyQuotaService returns a service whose tenant service sets MaxKeys to the
// keys held now plus extra; extra must be positive (0 means no limit).
func keyQuotaService(t *testing.T, extra int64) (*XKMSService, *qrdbsdk.Quotas) {
	t.Helper()
	require.Positive(t, extra)
	svc := setupDeriveService(t)
	q := &qrdbsdk.Quotas{MaxKeys: -1}
	svc.SetTenantService(&fakeTenantServicer{getReturn: &qrdbsdk.ServiceTenantInfo{ID: "quota", Name: "quota", Quotas: q}})
	q.MaxKeys = keyUsage(t, svc, "") + extra
	return svc, q
}

// keyUsage returns the keys the tenant holds in the service's backends.
func keyUsage(t *testing.T, svc *XKMSService, tenant string) int64 {
	t.Helper()
	n, err := svc.tenantKeyCount(context.Background(), recordTenant(tenant))
	require.NoError(t, err)
	return n
}

func requireKeyQuotaRefusal(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var qerr *ErrKeyQuota
	require.ErrorAs(t, err, &qerr)
	assert.Contains(t, qerr.Error(), "key quota exceeded for tenant "+`"`+qerr.TenantID+`"`)
	require.Error(t, qerr.Unwrap(), "the refusal must carry the quota cause")
	var sdkErr *qrdbsdk.QuotaExceededError
	require.ErrorAs(t, err, &sdkErr, "the cause must be the SDK quota error")
	assert.Equal(t, qerr.TenantID, sdkErr.TenantID)
	assert.Equal(t, keyQuotaResource, sdkErr.Resource)
	assert.Positive(t, sdkErr.Limit)
	assert.GreaterOrEqual(t, sdkErr.Current, sdkErr.Limit)
	assert.Equal(t, int64(1), sdkErr.Requested)
	assert.True(t, qrdbsdk.IsQuotaExceeded(err), "the SDK's quota check must match the refusal")
}


// requireKeySlotReleased asserts that the platform's last free key slot can
// be reserved again, so a failed operation released its reservation.
func requireKeySlotReleased(t *testing.T, svc *XKMSService) {
	t.Helper()
	done, err := svc.reserveKey(systemCtx())
	require.NoError(t, err, "a failed operation must release its key reservation")
	done()
}

func TestKeyQuota_GenerateKeyCountsOneKey(t *testing.T) {
	svc, _ := keyQuotaService(t, 10)
	before := keyUsage(t, svc, "")
	genKey(t, svc, "", "quota-signer", "ecdsa", 0)
	assert.Equal(t, before+1, keyUsage(t, svc, ""))
}

func TestKeyQuota_GenerateKeyRefusedIsTypedAndCreatesNoKey(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	genKey(t, svc, "", "quota-first", "ecdsa", 0)
	_, err := svc.GenerateKey(systemCtx(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-refused", Algorithm: "ecdsa",
	})
	requireKeyQuotaRefusal(t, err)
	assert.Equal(t, q.MaxKeys, keyUsage(t, svc, ""))

	_, err = svc.GetKeyMetadata(systemCtx(), keyRequest("quota-refused"))
	assert.Error(t, err, "a refused generate must not create the key")
}

func TestKeyQuota_GenerateKeyFailureTakesNoSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 2)
	genKey(t, svc, "", "quota-dup", "ecdsa", 0)
	_, err := svc.GenerateKey(systemCtx(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-dup", Algorithm: "ecdsa",
	})
	var exists *KeyExistsError
	require.ErrorAs(t, err, &exists, "the generate must fail in the backend on the existing key ID")
	assert.Equal(t, q.MaxKeys-1, keyUsage(t, svc, ""), "a failed generate must leave usage unchanged")
	requireKeySlotReleased(t, svc)
	genKey(t, svc, "", "quota-after-dup", "ecdsa", 0)
}

func TestKeyQuota_RotateKeyDoesNotCount(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	genKey(t, svc, "", "quota-rotate", "aes-256-gcm", 0)
	_, err := svc.RotateKey(systemCtx(), &transport.RotateKeyRequest{Backend: "software", KeyID: "quota-rotate"})
	require.NoError(t, err, "rotation must succeed at a full quota")
	assert.Equal(t, q.MaxKeys, keyUsage(t, svc, ""))
}

func TestKeyQuota_DeleteKeyFreesSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	withKeyPolicyStore(t, svc)
	genKey(t, svc, "", "quota-purge", "ecdsa", 0)
	require.NoError(t, svc.DeleteKey(systemCtx(), "software", "quota-purge"))
	assert.Equal(t, q.MaxKeys, keyUsage(t, svc, ""), "a key pending deletion keeps its slot")
	purgeAllDue(t, svc)
	assert.Equal(t, q.MaxKeys-1, keyUsage(t, svc, ""))
	genKey(t, svc, "", "quota-after-purge", "ecdsa", 0)
}

// purgeAllDue purges every key whose deletion window has passed, as the
// host's purge tick does once the window ends.
func purgeAllDue(t *testing.T, svc *XKMSService) {
	t.Helper()
	due := time.Now().Add(keypolicy.DefaultDeletionWindow + time.Hour)
	purged, err := svc.PurgeAllDueKeys(context.Background(), due)
	require.NoError(t, err)
	require.Positive(t, purged)
}

func TestKeyQuota_DeleteKeyFreesOwnerTenantSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	withKeyPolicyStore(t, svc)
	q.MaxKeys = 1
	genKey(t, svc, "tenant-a", "quota-owned", "ecdsa", 0)
	require.Equal(t, int64(1), keyUsage(t, svc, "tenant-a"))

	require.NoError(t, svc.DeleteKey(ctxFor("tenant-a"), "software", "quota-owned"))
	assert.Equal(t, int64(1), keyUsage(t, svc, "tenant-a"), "a key pending deletion keeps the owner's slot")
	purgeAllDue(t, svc)
	assert.Equal(t, int64(0), keyUsage(t, svc, "tenant-a"), "the owner's slot must be free")
	genKey(t, svc, "tenant-a", "quota-owned-next", "ecdsa", 0)
}

func TestKeyQuota_EnforcedFromStoredKeysAcrossServiceState(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	withKeyPolicyStore(t, svc)
	q.MaxKeys = 1
	genKey(t, svc, "tenant-a", "quota-durable", "ecdsa", 0)

	svc.keyQuota = keyQuota{}
	_, err := svc.GenerateKey(ctxFor("tenant-a"), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-durable-refused", KeyType: "signing", Algorithm: "ecdsa",
	})
	requireKeyQuotaRefusal(t, err)

	require.NoError(t, svc.DeleteKey(ctxFor("tenant-a"), "software", "quota-durable"))
	svc.keyQuota = keyQuota{}
	_, err = svc.GenerateKey(ctxFor("tenant-a"), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-durable-pending", KeyType: "signing", Algorithm: "ecdsa",
	})
	requireKeyQuotaRefusal(t, err)

	purgeAllDue(t, svc)
	svc.keyQuota = keyQuota{}
	genKey(t, svc, "tenant-a", "quota-durable-next", "ecdsa", 0)
}

func TestKeyQuota_InFlightReservationCounts(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	q.MaxKeys = 1
	done, err := svc.reserveKey(ctxFor("tenant-a"))
	require.NoError(t, err)
	_, err = svc.reserveKey(ctxFor("tenant-a"))
	requireKeyQuotaRefusal(t, err)
	done()
	done2, err := svc.reserveKey(ctxFor("tenant-a"))
	require.NoError(t, err, "a finished reservation must free its slot")
	done2()
}

// listGate holds every backend listing made for one tenant until released.
type listGate struct {
	tenant  string
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

// gatedListBackend blocks ListKeys for the gate's tenant.
type gatedListBackend struct {
	Backend
	gate *listGate
}

func (b *gatedListBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if tenant, err := callerTenant(ctx, "list keys"); err == nil && tenant == b.gate.tenant {
		b.gate.once.Do(func() { close(b.gate.entered) })
		<-b.gate.release
	}
	return b.Backend.ListKeys(ctx)
}

func TestKeyQuota_TenantsReserveIndependently(t *testing.T) {
	svc, _ := keyQuotaService(t, 10)
	gate := &listGate{tenant: "tenant-a", entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate.release) }) }
	t.Cleanup(release)
	svc.mu.Lock()
	for name, b := range svc.backends {
		svc.backends[name] = &gatedListBackend{Backend: b, gate: gate}
	}
	svc.mu.Unlock()

	reserve := func(tenant string, out chan<- error) {
		done, err := svc.reserveKey(ctxFor(tenant))
		if err == nil {
			done()
		}
		out <- err
	}
	aErr := make(chan error, 1)
	go reserve("tenant-a", aErr)
	select {
	case <-gate.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("tenant-a reservation never listed keys")
	}

	// Tenant A's reservation is blocked inside a backend listing; tenant
	// B's reservation for its own tenant must not wait on it.
	bErr := make(chan error, 1)
	go reserve("tenant-b", bErr)
	select {
	case err := <-bErr:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		release()
		t.Fatal("tenant-b reservation waited on tenant-a's key listing")
	}
	release()
	require.NoError(t, <-aErr)
}

func TestKeyQuota_UnlimitedWithoutTenantService(t *testing.T) {
	svc := setupDeriveService(t)
	done, err := svc.reserveKey(ctxFor("tenant-a"))
	require.NoError(t, err)
	done()
}

func TestKeyQuota_CopyKeyRefusedIsTyped(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	genKey(t, svc, "", "quota-copy-src", "ecdsa", 0)
	_, err := svc.CopyKey(systemCtx(), &transport.CopyKeyRequest{
		SourceBackend: "software", SourceKeyID: "quota-copy-src",
		DestBackend: "software", DestKeyID: "quota-copy-dst",
	})
	requireKeyQuotaRefusal(t, err)
	assert.Equal(t, q.MaxKeys, keyUsage(t, svc, ""))
}

func TestKeyQuota_CopyKeyFailureTakesNoSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 2)
	genKey(t, svc, "", "quota-copy-fail-src", "ecdsa", 0)
	_, err := svc.CopyKey(systemCtx(), &transport.CopyKeyRequest{
		SourceBackend: "software", SourceKeyID: "quota-copy-fail-src",
		DestBackend: "software", DestKeyID: "quota-copy-fail-dst",
		Algorithm: "not-a-wrapping-algorithm",
	})
	require.ErrorIs(t, err, backend.ErrInvalidAlgorithm, "the copy must fail in the backend on the wrapping algorithm")
	assert.Equal(t, q.MaxKeys-1, keyUsage(t, svc, ""))
	requireKeySlotReleased(t, svc)
	genKey(t, svc, "", "quota-after-copy-fail", "ecdsa", 0)
}

func TestKeyQuota_ImportKeyFailureTakesNoSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	_, err := svc.ImportKey(systemCtx(), &transport.ImportKeyRequest{
		Backend: "software", KeyID: "quota-import", KeyType: "aes", KeySize: 256,
		Algorithm:          string(backend.WrappingAlgorithmRSAES_OAEP_SHA_256),
		WrappedKeyMaterial: []byte("not wrapped key material"),
		ImportToken:        []byte("unknown import token"),
	})
	require.ErrorIs(t, err, backend.ErrKeyNotFound, "the import must fail in the backend on the unknown import token")
	assert.Equal(t, q.MaxKeys-1, keyUsage(t, svc, ""))
	requireKeySlotReleased(t, svc)
	genKey(t, svc, "", "quota-after-import-fail", "ecdsa", 0)
}

func TestKeyQuota_UnwrapKeyByIDCountsOneKey(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	ctx := systemCtx()
	kek := storeSymmetricKey(t, svc, "quota-kek")
	target := storeSymmetricKey(t, svc, "quota-target")
	wrapped, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: kek, WrappingKeyBackend: "software", TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	require.NoError(t, err)
	before := keyUsage(t, svc, "")

	_, err = svc.UnwrapKeyByID(ctx, unwrapQuotaRequest(wrapped.WrappedKey, kek, "quota-unwrapped"))
	require.NoError(t, err)
	assert.Equal(t, before+1, keyUsage(t, svc, ""), "an unwrapped key must count as one key")

	q.MaxKeys = before + 1
	_, err = svc.UnwrapKeyByID(ctx, unwrapQuotaRequest(wrapped.WrappedKey, kek, "quota-unwrapped-refused"))
	requireKeyQuotaRefusal(t, err)
	_, err = svc.GetKeyMetadata(ctx, keyRequest("quota-unwrapped-refused"))
	assert.Error(t, err, "a refused unwrap must not create the key")
}

func TestKeyQuota_UnwrapKeyByIDFailureTakesNoSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	ctx := systemCtx()
	kek := storeSymmetricKey(t, svc, "quota-kek-fail")
	target := storeSymmetricKey(t, svc, "quota-target-fail")
	wrapped, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: kek, WrappingKeyBackend: "software", TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	require.NoError(t, err)
	q.MaxKeys = keyUsage(t, svc, "") + 1

	_, err = svc.UnwrapKeyByID(ctx, unwrapQuotaRequest(wrapped.WrappedKey, kek, target))
	require.ErrorIs(t, err, backend.ErrKeyAlreadyExists, "unwrapping onto an existing key ID must fail in the import")
	assert.Equal(t, q.MaxKeys-1, keyUsage(t, svc, ""), "a failed unwrap must leave usage unchanged")
	requireKeySlotReleased(t, svc)
	genKey(t, svc, "", "quota-after-unwrap-fail", "ecdsa", 0)
}

func TestKeyQuota_EnforcesTenantServiceMaxKeys(t *testing.T) {
	svc := setupDeriveService(t)
	// The go-qrdb tenant service registers tenant-a and tenant-b.
	svc.SetTenantService(newBindingTestService(t).tenantService)
	_, err := svc.UpdateTenantQuotas(systemCtx(), &transport.UpdateTenantQuotasRequest{
		TenantID: "tenant-a", Quotas: transport.TenantQuotas{MaxKeys: 1},
	})
	require.NoError(t, err)

	genKey(t, svc, "tenant-a", "quota-qrdb-first", "ecdsa", 0)
	_, err = svc.GenerateKey(ctxFor("tenant-a"), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-qrdb-refused", KeyType: "signing", Algorithm: "ecdsa",
	})
	requireKeyQuotaRefusal(t, err)

	genKey(t, svc, "tenant-unregistered", "quota-qrdb-free-1", "ecdsa", 0)
	genKey(t, svc, "tenant-unregistered", "quota-qrdb-free-2", "ecdsa", 0)
	genKey(t, svc, "", "quota-qrdb-system", "ecdsa", 0)
}

// TestKeyQuota_UsesCallerTenant: the quota check uses the caller's tenant, so
// a caller at its key limit cannot escape it through the request's tenant
// field, neither by leaving it empty nor by naming another tenant.
func TestKeyQuota_UsesCallerTenant(t *testing.T) {
	svc := setupDeriveService(t)
	svc.SetTenantService(newBindingTestService(t).tenantService)
	_, err := svc.UpdateTenantQuotas(systemCtx(), &transport.UpdateTenantQuotasRequest{
		TenantID: "tenant-a", Quotas: transport.TenantQuotas{MaxKeys: 1},
	})
	require.NoError(t, err)
	genKey(t, svc, "tenant-a", "quota-caller-first", "ecdsa", 0)
	before := keyUsage(t, svc, "tenant-a")

	// The key counts against the ctx caller's limit, not the system
	// tenant's.
	_, err = svc.GenerateKey(ctxFor("tenant-a"), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-caller-empty", KeyType: "signing", Algorithm: "ecdsa",
	})
	requireKeyQuotaRefusal(t, err)
	require.Equal(t, before, keyUsage(t, svc, "tenant-a"))
	require.Equal(t, int64(0), keyUsage(t, svc, "tenant-b"))
}

func unwrapQuotaRequest(wrappedKey []byte, kek, targetID string) *transport.UnwrapKeyByIDRequest {
	return &transport.UnwrapKeyByIDRequest{
		WrappedKey: wrappedKey, UnwrappingKeyID: kek, UnwrappingKeyBackend: "software", Algorithm: string(types.WrapAESKW),
		TargetKeyID: targetID, TargetKeyBackend: "software", TargetKeyType: "aes", TargetKeySize: 256,
	}
}
