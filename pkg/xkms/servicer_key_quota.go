package xkms

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// keyQuotaResource names the quota resource ErrKeyQuota reports; it is the
// keys resource of go-qrdb's tenant quotas.
const keyQuotaResource = "keys"

// ErrKeyQuota is returned when creating a key would exceed the tenant's
// go-qrdb MaxKeys quota. Err is the SDK's *qrdbsdk.QuotaExceededError, so
// errors.As reaches the tenant, resource, current usage and limit.
type ErrKeyQuota struct {
	TenantID string
	Err      error
}

// Error returns the error message.
func (e *ErrKeyQuota) Error() string {
	return fmt.Sprintf("key quota exceeded for tenant %q: %v", e.TenantID, e.Err)
}

// Unwrap returns the SDK quota error.
func (e *ErrKeyQuota) Unwrap() error { return e.Err }

// keyQuota serialises key reservations per tenant and counts the creations
// in flight. mu only finds or creates a tenant's slot; the slot's own lock
// is held across the tenant's key count, so one tenant never waits on
// another tenant's backend listings. The in-flight count is per process:
// MaxKeys is enforced per xkmsd instance.
type keyQuota struct {
	mu    sync.Mutex
	slots map[string]*tenantSlot
}

// tenantSlot serialises one tenant's reservations. refs counts the callers
// waiting on or holding the slot plus the reservations in flight; the slot
// is dropped when it reaches zero.
type tenantSlot struct {
	mu       sync.Mutex
	inFlight int64
	refs     int
}

// acquire returns the tenant's slot with one more reference.
func (q *keyQuota) acquire(tenantID string) *tenantSlot {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.slots == nil {
		q.slots = make(map[string]*tenantSlot)
	}
	slot := q.slots[tenantID]
	if slot == nil {
		slot = &tenantSlot{}
		q.slots[tenantID] = slot
	}
	slot.refs++
	return slot
}

// release drops one reference to the tenant's slot.
func (q *keyQuota) release(tenantID string, slot *tenantSlot) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if slot.refs--; slot.refs <= 0 {
		delete(q.slots, tenantID)
	}
}

// reserveKey admits one new key for the tenant against its go-qrdb MaxKeys
// quota; the caller runs done when the creation has finished or failed.
func (s *XKMSService) reserveKey(ctx context.Context) (done func(), err error) {
	// The quota check uses the caller's tenant from the ctx identity.
	tenant, err := callerTenant(ctx, "reserve key")
	if err != nil {
		return nil, err
	}
	tenantID := recordTenant(tenant)
	limit, err := s.tenantKeyLimit(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		return func() {}, nil
	}

	q := &s.keyQuota
	slot := q.acquire(tenantID)
	slot.mu.Lock()
	held, err := s.tenantKeyCount(ctx, tenantID)
	if err == nil {
		if current := held + slot.inFlight; current >= limit {
			err = &ErrKeyQuota{TenantID: tenantID, Err: &qrdbsdk.QuotaExceededError{
				TenantID: tenantID, Resource: keyQuotaResource, Current: current, Limit: limit, Requested: 1,
			}}
		}
	}
	if err != nil {
		slot.mu.Unlock()
		q.release(tenantID, slot)
		return nil, err
	}
	// The reservation keeps its reference until done, so the slot and its
	// in-flight count outlive the lock.
	slot.inFlight++
	slot.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			slot.mu.Lock()
			slot.inFlight--
			slot.mu.Unlock()
			q.release(tenantID, slot)
		})
	}, nil
}

// tenantKeyLimit returns the tenant's MaxKeys from the tenant service; 0
// means no limit.
func (s *XKMSService) tenantKeyLimit(ctx context.Context, tenantID string) (int64, error) {
	if s.tenantService == nil {
		return 0, nil
	}
	lookup := tenantID
	if lookup == "" {
		lookup = qrdbsdk.SystemTenantID
	}
	info, err := s.tenantService.GetTenant(ctx, lookup)
	if err != nil {
		if errors.Is(err, qrdbsdk.ErrTenantMissing) || qrdbsdk.IsNotFound(err) {
			return 0, nil
		}
		return 0, err
	}
	if info == nil || info.Quotas == nil || info.Quotas.MaxKeys <= 0 {
		return 0, nil
	}
	return info.Quotas.MaxKeys, nil
}

// tenantKeyCount returns the number of keys the tenant holds across the
// backends; versions of one key count once.
func (s *XKMSService) tenantKeyCount(ctx context.Context, tenantID string) (int64, error) {
	s.mu.RLock()
	backends := maps.Clone(s.backends)
	s.mu.RUnlock()

	type storedKey struct{ backend, keyID string }
	seen := make(map[storedKey]struct{})
	for name, b := range backends {
		keys, err := b.ListKeys(ctx)
		if err != nil {
			return 0, &ErrOperationWrap{Sentinel: ErrOperationFailed, Err: err}
		}
		for _, attrs := range keys {
			if attrs == nil || !isServiceKey(attrs) || recordTenant(attrs.TenantID) != tenantID {
				continue
			}
			keyID, _, ok := keyversion.Parse(attrs.CN)
			if !ok {
				keyID = attrs.CN
			}
			seen[storedKey{backend: name, keyID: keyID}] = struct{}{}
		}
	}
	return int64(len(seen)), nil
}
