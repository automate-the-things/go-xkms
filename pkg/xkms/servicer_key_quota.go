package xkms

import (
	"context"
	"fmt"
)

// KeyQuota counts the keys each tenant holds against the tenant's key limit.
type KeyQuota interface {
	// ReserveKey takes one key from the tenant's quota, or returns an error
	// when the tenant is at its limit.
	ReserveKey(ctx context.Context, tenantID string) error
	// ReleaseKey returns one key to the tenant's quota.
	ReleaseKey(ctx context.Context, tenantID string) error
}

// ErrKeyQuota reports a key create refused by the tenant's key quota.
type ErrKeyQuota struct {
	TenantID string
	Err      error
}

// Error returns the error message.
func (e *ErrKeyQuota) Error() string {
	return fmt.Sprintf("key quota exceeded for tenant %q: %v", e.TenantID, e.Err)
}

// Unwrap returns the quota's own error.
func (e *ErrKeyQuota) Unwrap() error { return e.Err }

// SetKeyQuota sets the per-tenant key quota; nil removes the limit.
func (s *XKMSService) SetKeyQuota(q KeyQuota) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyQuota = q
}

func (s *XKMSService) currentKeyQuota() KeyQuota {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyQuota
}

// reserveKey takes one key from the tenant's quota and returns the release
// to call if the create then fails.
func (s *XKMSService) reserveKey(ctx context.Context, tenantID string) (func(), error) {
	q := s.currentKeyQuota()
	if q == nil {
		return func() {}, nil
	}
	if err := q.ReserveKey(ctx, tenantID); err != nil {
		return nil, &ErrKeyQuota{TenantID: tenantID, Err: err}
	}
	return func() { _ = q.ReleaseKey(context.WithoutCancel(ctx), tenantID) }, nil
}

// releaseKey returns one key to the tenant's quota after a delete.
func (s *XKMSService) releaseKey(ctx context.Context, tenantID string) {
	if q := s.currentKeyQuota(); q != nil {
		_ = q.ReleaseKey(context.WithoutCancel(ctx), tenantID)
	}
}
