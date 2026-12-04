package xkms

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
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
	_, err := svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-refused", Algorithm: "ecdsa",
	})
	requireKeyQuotaRefusal(t, err)
	assert.Equal(t, q.MaxKeys, keyUsage(t, svc, ""))

	_, err = svc.GetKeyMetadata(context.Background(), keyRequest("quota-refused"))
	assert.Error(t, err, "a refused generate must not create the key")
}

func TestKeyQuota_GenerateKeyFailureTakesNoSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 2)
	genKey(t, svc, "", "quota-dup", "ecdsa", 0)
	_, err := svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-dup", Algorithm: "ecdsa",
	})
	require.Error(t, err)
	assert.Equal(t, q.MaxKeys-1, keyUsage(t, svc, ""), "a failed generate must leave usage unchanged")
	genKey(t, svc, "", "quota-after-dup", "ecdsa", 0)
}

func TestKeyQuota_RotateKeyDoesNotCount(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	genKey(t, svc, "", "quota-rotate", "aes-256-gcm", 0)
	_, err := svc.RotateKey(context.Background(), &transport.RotateKeyRequest{Backend: "software", KeyID: "quota-rotate"})
	require.NoError(t, err, "rotation must succeed at a full quota")
	assert.Equal(t, q.MaxKeys, keyUsage(t, svc, ""))
}

func TestKeyQuota_DeleteKeyFreesSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	genKey(t, svc, "", "quota-purge", "ecdsa", 0)
	require.NoError(t, svc.DeleteKey(context.Background(), "software", "quota-purge"))
	assert.Equal(t, q.MaxKeys-1, keyUsage(t, svc, ""))
	genKey(t, svc, "", "quota-after-purge", "ecdsa", 0)
}

func TestKeyQuota_DeleteKeyFreesOwnerTenantSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	q.MaxKeys = 1
	genKey(t, svc, "tenant-a", "quota-owned", "ecdsa", 0)
	require.Equal(t, int64(1), keyUsage(t, svc, "tenant-a"))

	require.NoError(t, svc.DeleteKey(ctxFor("tenant-a"), "software", "quota-owned"))
	assert.Equal(t, int64(0), keyUsage(t, svc, "tenant-a"), "the owner's slot must be free")
	genKey(t, svc, "tenant-a", "quota-owned-next", "ecdsa", 0)
}

func TestKeyQuota_EnforcedFromStoredKeysAcrossServiceState(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	q.MaxKeys = 1
	genKey(t, svc, "tenant-a", "quota-durable", "ecdsa", 0)

	svc.keyQuota = keyQuota{}
	_, err := svc.GenerateKey(ctxFor("tenant-a"), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-durable-refused", KeyType: "signing", Algorithm: "ecdsa", TenantID: "tenant-a",
	})
	requireKeyQuotaRefusal(t, err)

	require.NoError(t, svc.DeleteKey(ctxFor("tenant-a"), "software", "quota-durable"))
	svc.keyQuota = keyQuota{}
	genKey(t, svc, "tenant-a", "quota-durable-next", "ecdsa", 0)
}

func TestKeyQuota_InFlightReservationCounts(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	q.MaxKeys = 1
	done, err := svc.reserveKey(ctxFor("tenant-a"), "GenerateKey", "tenant-a")
	require.NoError(t, err)
	_, err = svc.reserveKey(ctxFor("tenant-a"), "GenerateKey", "tenant-a")
	requireKeyQuotaRefusal(t, err)
	done()
	done2, err := svc.reserveKey(ctxFor("tenant-a"), "GenerateKey", "tenant-a")
	require.NoError(t, err, "a finished reservation must free its slot")
	done2()
}

func TestKeyQuota_UnlimitedWithoutTenantService(t *testing.T) {
	svc := setupDeriveService(t)
	done, err := svc.reserveKey(ctxFor("tenant-a"), "GenerateKey", "tenant-a")
	require.NoError(t, err)
	done()
}

func TestKeyQuota_CopyKeyRefusedIsTyped(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	genKey(t, svc, "", "quota-copy-src", "ecdsa", 0)
	_, err := svc.CopyKey(context.Background(), &transport.CopyKeyRequest{
		SourceBackend: "software", SourceKeyID: "quota-copy-src",
		DestBackend: "software", DestKeyID: "quota-copy-dst",
	})
	requireKeyQuotaRefusal(t, err)
	assert.Equal(t, q.MaxKeys, keyUsage(t, svc, ""))
}

func TestKeyQuota_CopyKeyFailureTakesNoSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 2)
	genKey(t, svc, "", "quota-copy-fail-src", "ecdsa", 0)
	_, err := svc.CopyKey(context.Background(), &transport.CopyKeyRequest{
		SourceBackend: "software", SourceKeyID: "quota-copy-fail-src",
		DestBackend: "software", DestKeyID: "quota-copy-fail-dst",
		Algorithm: "not-a-wrapping-algorithm",
	})
	require.Error(t, err)
	assert.Equal(t, q.MaxKeys-1, keyUsage(t, svc, ""))
	genKey(t, svc, "", "quota-after-copy-fail", "ecdsa", 0)
}

func TestKeyQuota_ImportKeyFailureTakesNoSlot(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	_, err := svc.ImportKey(context.Background(), &transport.ImportKeyRequest{
		Backend: "software", KeyID: "quota-import", KeyType: "aes", KeySize: 256,
		Algorithm:          string(backend.WrappingAlgorithmRSAES_OAEP_SHA_256),
		WrappedKeyMaterial: []byte("not wrapped key material"),
		ImportToken:        []byte("unknown import token"),
	})
	require.Error(t, err)
	assert.Equal(t, q.MaxKeys-1, keyUsage(t, svc, ""))
	genKey(t, svc, "", "quota-after-import-fail", "ecdsa", 0)
}

func TestKeyQuota_UnwrapKeyByIDCountsOneKey(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	ctx := context.Background()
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
	ctx := context.Background()
	kek := storeSymmetricKey(t, svc, "quota-kek-fail")
	target := storeSymmetricKey(t, svc, "quota-target-fail")
	wrapped, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: kek, WrappingKeyBackend: "software", TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	require.NoError(t, err)
	q.MaxKeys = keyUsage(t, svc, "") + 1

	_, err = svc.UnwrapKeyByID(ctx, unwrapQuotaRequest(wrapped.WrappedKey, kek, target))
	require.Error(t, err, "unwrapping onto an existing key ID must fail in the import")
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
		Backend: "software", KeyID: "quota-qrdb-refused", KeyType: "signing", Algorithm: "ecdsa", TenantID: "tenant-a",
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

	// An omitted tenant field means the caller's tenant: it is counted
	// against the caller's limit, not the system tenant's.
	_, err = svc.GenerateKey(ctxFor("tenant-a"), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-caller-empty", KeyType: "signing", Algorithm: "ecdsa",
	})
	requireKeyQuotaRefusal(t, err)
	// A tenant field naming another tenant is refused before the quota check.
	_, err = svc.GenerateKey(ctxFor("tenant-a"), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-caller-other", KeyType: "signing", Algorithm: "ecdsa", TenantID: "tenant-b",
	})
	var binding *TenantBindingError
	require.ErrorAs(t, err, &binding)
	require.Equal(t, before, keyUsage(t, svc, "tenant-a"))
	require.Equal(t, int64(0), keyUsage(t, svc, "tenant-b"))
}

func unwrapQuotaRequest(wrappedKey []byte, kek, targetID string) *transport.UnwrapKeyByIDRequest {
	return &transport.UnwrapKeyByIDRequest{
		WrappedKey: wrappedKey, UnwrappingKeyID: kek, UnwrappingKeyBackend: "software", Algorithm: string(types.WrapAESKW),
		TargetKeyID: targetID, TargetKeyBackend: "software", TargetKeyType: "aes", TargetKeySize: 256,
	}
}
