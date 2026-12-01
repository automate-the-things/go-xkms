package xkms

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	errFakeKeyQuotaFull    = errors.New("fake key quota full")
	errFakeKeyQuotaRelease = errors.New("fake key quota release failed")
)

// fakeKeyQuota is an in-memory KeyQuota with a per-tenant key limit.
type fakeKeyQuota struct {
	mu         sync.Mutex
	limit      int64
	used       map[string]int64
	reserves   int
	releases   int
	releaseErr error
}

func newFakeKeyQuota(limit int64) *fakeKeyQuota {
	return &fakeKeyQuota{limit: limit, used: map[string]int64{}}
}

func (q *fakeKeyQuota) ReserveKey(_ context.Context, tenantID string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.used[tenantID] >= q.limit {
		return errFakeKeyQuotaFull
	}
	q.used[tenantID]++
	q.reserves++
	return nil
}

func (q *fakeKeyQuota) ReleaseKey(_ context.Context, tenantID string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.releaseErr != nil {
		return q.releaseErr
	}
	if q.used[tenantID] > 0 {
		q.used[tenantID]--
	}
	q.releases++
	return nil
}

func (q *fakeKeyQuota) setLimit(limit int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.limit = limit
}

func (q *fakeKeyQuota) setReleaseErr(err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.releaseErr = err
}

func (q *fakeKeyQuota) usage(tenantID string) int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.used[tenantID]
}

func keyQuotaService(t *testing.T, limit int64) (*XKMSService, *fakeKeyQuota) {
	t.Helper()
	svc := setupDeriveService(t)
	q := newFakeKeyQuota(limit)
	svc.SetKeyQuota(q)
	return svc, q
}

func TestKeyQuota_GenerateKeyReservesOneKey(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	genKey(t, svc, "", "quota-signer", "ecdsa", 0)
	assert.Equal(t, int64(1), q.usage(""))
	assert.Equal(t, 1, q.reserves)
	assert.Equal(t, 0, q.releases)
}

func TestKeyQuota_GenerateKeyRefusedIsTypedAndCreatesNoKey(t *testing.T) {
	svc, q := keyQuotaService(t, 0)
	_, err := svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-refused", Algorithm: "ecdsa",
	})
	require.Error(t, err)
	var qerr *ErrKeyQuota
	require.ErrorAs(t, err, &qerr)
	assert.ErrorIs(t, err, errFakeKeyQuotaFull)
	assert.Equal(t, int64(0), q.usage(""))

	_, err = svc.GetKeyMetadata(context.Background(), keyRequest("quota-refused"))
	assert.Error(t, err, "a refused generate must not create the key")
}

func TestKeyQuota_GenerateKeyFailureReleasesReservation(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	genKey(t, svc, "", "quota-dup", "ecdsa", 0)
	_, err := svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-dup", Algorithm: "ecdsa",
	})
	require.Error(t, err)
	assert.Equal(t, int64(1), q.usage(""), "a failed generate must leave usage unchanged")
	assert.Equal(t, q.reserves-1, q.releases)
}

func TestKeyQuota_RotateKeyDoesNotCount(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	genKey(t, svc, "", "quota-rotate", "aes-256-gcm", 0)
	_, err := svc.RotateKey(context.Background(), &transport.RotateKeyRequest{Backend: "software", KeyID: "quota-rotate"})
	require.NoError(t, err, "rotation must succeed at a full quota")
	assert.Equal(t, int64(1), q.usage(""))
	assert.Equal(t, 1, q.reserves)
}

func TestKeyQuota_DeleteKeyReleasesReservation(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	genKey(t, svc, "", "quota-purge", "ecdsa", 0)
	require.NoError(t, svc.DeleteKey(context.Background(), "software", "quota-purge"))
	assert.Equal(t, int64(0), q.usage(""))
	assert.Equal(t, 1, q.releases)
}

func TestKeyQuota_CopyKeyRefusedIsTyped(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	genKey(t, svc, "", "quota-copy-src", "ecdsa", 0)
	_, err := svc.CopyKey(context.Background(), &transport.CopyKeyRequest{
		SourceBackend: "software", SourceKeyID: "quota-copy-src",
		DestBackend: "software", DestKeyID: "quota-copy-dst",
	})
	require.Error(t, err)
	var qerr *ErrKeyQuota
	require.ErrorAs(t, err, &qerr)
	assert.Equal(t, int64(1), q.usage(""))
}

func TestKeyQuota_CopyKeyFailureReleasesReservation(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	genKey(t, svc, "", "quota-copy-fail-src", "ecdsa", 0)
	_, err := svc.CopyKey(context.Background(), &transport.CopyKeyRequest{
		SourceBackend: "software", SourceKeyID: "quota-copy-fail-src",
		DestBackend: "software", DestKeyID: "quota-copy-fail-dst",
		Algorithm: "not-a-wrapping-algorithm",
	})
	require.Error(t, err)
	assert.Equal(t, 2, q.reserves, "the copy must reserve before it fails")
	assert.Equal(t, 1, q.releases, "the failed copy must release its reservation")
	assert.Equal(t, int64(1), q.usage(""))
}

func TestKeyQuota_ImportKeyFailureReleasesReservation(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	_, err := svc.ImportKey(context.Background(), &transport.ImportKeyRequest{
		Backend: "software", KeyID: "quota-import", KeyType: "aes", KeySize: 256,
		Algorithm:          string(backend.WrappingAlgorithmRSAES_OAEP_SHA_256),
		WrappedKeyMaterial: []byte("not wrapped key material"),
		ImportToken:        []byte("unknown import token"),
	})
	require.Error(t, err)
	assert.Equal(t, 1, q.reserves, "the import must reserve before it fails")
	assert.Equal(t, 1, q.releases, "the failed import must release its reservation")
	assert.Equal(t, int64(0), q.usage(""))
}

func TestKeyQuota_DeleteKeyReleasesOwnerTenant(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	genKey(t, svc, "tenant-a", "quota-owned", "ecdsa", 0)
	require.Equal(t, int64(1), q.usage("tenant-a"))

	require.NoError(t, svc.DeleteKey(context.Background(), "software", "quota-owned"))
	assert.Equal(t, int64(0), q.usage("tenant-a"), "the owner's slot must be released")
	assert.Equal(t, 1, q.releases)
}

func TestKeyQuota_UnwrapKeyByIDReservesOneKey(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	ctx := context.Background()
	kek := storeSymmetricKey(t, svc, "quota-kek")
	target := storeSymmetricKey(t, svc, "quota-target")
	wrapped, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: kek, WrappingKeyBackend: "software", TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	require.NoError(t, err)
	before := q.reserves

	_, err = svc.UnwrapKeyByID(ctx, unwrapQuotaRequest(wrapped.WrappedKey, kek, "quota-unwrapped"))
	require.NoError(t, err)
	assert.Equal(t, before+1, q.reserves, "an unwrapped key must reserve one key")

	q.setLimit(int64(q.reserves))
	_, err = svc.UnwrapKeyByID(ctx, unwrapQuotaRequest(wrapped.WrappedKey, kek, "quota-unwrapped-refused"))
	require.Error(t, err)
	var qerr *ErrKeyQuota
	require.ErrorAs(t, err, &qerr)
	_, err = svc.GetKeyMetadata(ctx, keyRequest("quota-unwrapped-refused"))
	assert.Error(t, err, "a refused unwrap must not create the key")
}

func TestKeyQuota_UnwrapKeyByIDFailureReleasesReservation(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	ctx := context.Background()
	kek := storeSymmetricKey(t, svc, "quota-kek-fail")
	target := storeSymmetricKey(t, svc, "quota-target-fail")
	wrapped, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: kek, WrappingKeyBackend: "software", TargetKeyID: target, TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	require.NoError(t, err)

	_, err = svc.UnwrapKeyByID(ctx, unwrapQuotaRequest(wrapped.WrappedKey, kek, target))
	require.Error(t, err, "unwrapping onto an existing key ID must fail in the import")
	assert.Equal(t, 1, q.reserves, "the unwrap must reserve before the import fails")
	assert.Equal(t, 1, q.releases, "a failed unwrap must release what it reserved")
}

func TestKeyQuota_DeleteKeyReleaseFailureIsSurfacedAndRetried(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	genKey(t, svc, "", "quota-release-fail", "ecdsa", 0)
	q.setReleaseErr(errFakeKeyQuotaRelease)

	err := svc.DeleteKey(context.Background(), "software", "quota-release-fail")
	require.Error(t, err)
	var rerr *ErrKeyQuotaRelease
	require.ErrorAs(t, err, &rerr)
	assert.ErrorIs(t, err, errFakeKeyQuotaRelease)
	assert.Equal(t, 1, svc.PendingKeyQuotaReleases())
	assert.Equal(t, int64(1), q.usage(""))

	q.setReleaseErr(nil)
	require.NoError(t, svc.RetryKeyQuotaReleases(context.Background()))
	assert.Equal(t, 0, svc.PendingKeyQuotaReleases())
	assert.Equal(t, int64(0), q.usage(""))
}

func TestKeyQuota_RollbackReleaseFailureIsSurfacedAndRetried(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	genKey(t, svc, "", "quota-rollback-dup", "ecdsa", 0)
	q.setReleaseErr(errFakeKeyQuotaRelease)

	_, err := svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "quota-rollback-dup", KeyType: "signing", Algorithm: "ecdsa",
	})
	require.Error(t, err)
	var rerr *ErrKeyQuotaRelease
	require.ErrorAs(t, err, &rerr)
	assert.Equal(t, 1, svc.PendingKeyQuotaReleases())

	q.setReleaseErr(nil)
	genKey(t, svc, "", "quota-rollback-next", "ecdsa", 0)
	assert.Equal(t, 0, svc.PendingKeyQuotaReleases(), "the next reservation must retry the pending release")
	assert.Equal(t, int64(2), q.usage(""))
}

func unwrapQuotaRequest(wrappedKey []byte, kek, targetID string) *transport.UnwrapKeyByIDRequest {
	return &transport.UnwrapKeyByIDRequest{
		WrappedKey: wrappedKey, UnwrappingKeyID: kek, UnwrappingKeyBackend: "software", Algorithm: string(types.WrapAESKW),
		TargetKeyID: targetID, TargetKeyBackend: "software", TargetKeyType: "aes", TargetKeySize: 256,
	}
}
