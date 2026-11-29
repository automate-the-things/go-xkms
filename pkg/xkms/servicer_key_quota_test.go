package xkms

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errFakeKeyQuotaFull = errors.New("fake key quota full")

// fakeKeyQuota is an in-memory KeyQuota with a per-tenant key limit.
type fakeKeyQuota struct {
	mu       sync.Mutex
	limit    int64
	used     map[string]int64
	reserves int
	releases int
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
	if q.used[tenantID] > 0 {
		q.used[tenantID]--
	}
	q.releases++
	return nil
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
	_, err := svc.CopyKey(context.Background(), &transport.CopyKeyRequest{
		SourceBackend: "software", SourceKeyID: "quota-ghost",
		DestBackend: "software", DestKeyID: "quota-ghost-dst",
	})
	require.Error(t, err)
	assert.Equal(t, int64(0), q.usage(""))
	assert.Equal(t, q.reserves, q.releases)
}

func TestKeyQuota_ImportKeyFailureReleasesReservation(t *testing.T) {
	svc, q := keyQuotaService(t, 10)
	_, err := svc.ImportKey(context.Background(), &transport.ImportKeyRequest{
		Backend: "software", KeyID: "quota-import",
	})
	require.Error(t, err)
	assert.Equal(t, int64(0), q.usage(""))
	assert.Equal(t, q.reserves, q.releases)
}
