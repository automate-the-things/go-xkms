package xkms

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"

	"github.com/jeremyhahn/go-qrdb/pkg/quota"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// ErrKeyQuota is returned when creating a key would exceed the tenant's
// go-qrdb MaxKeys quota.
type ErrKeyQuota struct {
	TenantID string
	Err      error
}

// Error returns the error message.
func (e *ErrKeyQuota) Error() string {
	return fmt.Sprintf("key quota exceeded for tenant %q: %v", e.TenantID, e.Err)
}

// Unwrap returns go-qrdb's quota error.
func (e *ErrKeyQuota) Unwrap() error { return e.Err }

// keyQuota serialises key reservations and counts the creations in flight.
type keyQuota struct {
	mu       sync.Mutex
	inFlight map[string]int64
}

// reserveKey admits one new key for the tenant against its go-qrdb MaxKeys
// quota; the caller runs done when the creation has finished or failed.
func (s *XKMSService) reserveKey(ctx context.Context, op, requested string) (done func(), err error) {
	// The quota check uses the caller's tenant, never the request's tenant
	// field. An empty field means the caller's tenant; a field naming
	// another tenant is refused.
	tenantID := recordTenant(callerTenant(ctx))
	if requested != "" && recordTenant(requested) != tenantID {
		return nil, refuseTenant(ctx, op, requested)
	}
	limit, err := s.tenantKeyLimit(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		return func() {}, nil
	}

	q := &s.keyQuota
	q.mu.Lock()
	defer q.mu.Unlock()
	held, err := s.tenantKeyCount(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if current := held + q.inFlight[tenantID]; current >= limit {
		return nil, &ErrKeyQuota{TenantID: tenantID, Err: &quota.ExceededError{
			TenantID: tenantID, Resource: quota.ResourceKeys, Current: current, Limit: limit,
		}}
	}
	if q.inFlight == nil {
		q.inFlight = make(map[string]int64)
	}
	q.inFlight[tenantID]++
	var once sync.Once
	return func() {
		once.Do(func() {
			q.mu.Lock()
			defer q.mu.Unlock()
			if q.inFlight[tenantID]--; q.inFlight[tenantID] <= 0 {
				delete(q.inFlight, tenantID)
			}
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
			if attrs == nil || recordTenant(attrs.TenantID) != tenantID {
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
