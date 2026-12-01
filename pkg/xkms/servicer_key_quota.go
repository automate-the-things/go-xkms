package xkms

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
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

// ErrKeyQuotaRelease reports a key slot the quota did not take back; the
// release is kept and retried by RetryKeyQuotaReleases and each reservation.
type ErrKeyQuotaRelease struct {
	TenantID string
	Err      error
}

// Error returns the error message.
func (e *ErrKeyQuotaRelease) Error() string {
	return fmt.Sprintf("key quota release failed for tenant %q (kept for retry): %v", e.TenantID, e.Err)
}

// Unwrap returns the quota's own error.
func (e *ErrKeyQuotaRelease) Unwrap() error { return e.Err }

// keyQuotaPending counts, per tenant, the releases the quota refused.
type keyQuotaPending struct {
	mu      sync.Mutex
	tenants map[string]int
}

func (p *keyQuotaPending) add(tenantID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tenants == nil {
		p.tenants = make(map[string]int)
	}
	p.tenants[tenantID]++
}

func (p *keyQuotaPending) total() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, c := range p.tenants {
		n += c
	}
	return n
}

// retry releases every pending slot it can and returns the failures joined.
func (p *keyQuotaPending) retry(ctx context.Context, q KeyQuota) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var errs []error
	for tenantID, c := range p.tenants {
		for ; c > 0; c-- {
			if err := q.ReleaseKey(ctx, tenantID); err != nil {
				errs = append(errs, &ErrKeyQuotaRelease{TenantID: tenantID, Err: err})
				break
			}
		}
		if c == 0 {
			delete(p.tenants, tenantID)
		} else {
			p.tenants[tenantID] = c
		}
	}
	return errors.Join(errs...)
}

// PendingKeyQuotaReleases returns the number of key releases awaiting retry.
func (s *XKMSService) PendingKeyQuotaReleases() int {
	return s.keyQuotaPending.total()
}

// RetryKeyQuotaReleases retries the key releases the quota refused earlier.
func (s *XKMSService) RetryKeyQuotaReleases(ctx context.Context) error {
	q := s.currentKeyQuota()
	if q == nil {
		return nil
	}
	return s.keyQuotaPending.retry(context.WithoutCancel(ctx), q)
}

// reserveKey takes one key from the tenant's quota and returns the release
// to call if the create then fails; the release returns err joined with any
// release failure.
func (s *XKMSService) reserveKey(ctx context.Context, tenantID string) (func(err error) error, error) {
	q := s.currentKeyQuota()
	if q == nil {
		return func(err error) error { return err }, nil
	}
	tenantID = recordTenant(tenantID)
	if err := s.keyQuotaPending.retry(context.WithoutCancel(ctx), q); err != nil {
		slog.WarnContext(ctx, "key quota release retry failed", "error", err)
	}
	if err := q.ReserveKey(ctx, tenantID); err != nil {
		return nil, &ErrKeyQuota{TenantID: tenantID, Err: err}
	}
	return func(err error) error {
		return errors.Join(err, s.releaseKey(ctx, tenantID))
	}, nil
}

// releaseKey returns one key to the tenant's quota; a refused release is
// kept for retry and returned as *ErrKeyQuotaRelease.
func (s *XKMSService) releaseKey(ctx context.Context, tenantID string) error {
	q := s.currentKeyQuota()
	if q == nil {
		return nil
	}
	tenantID = recordTenant(tenantID)
	if err := q.ReleaseKey(context.WithoutCancel(ctx), tenantID); err != nil {
		s.keyQuotaPending.add(tenantID)
		return &ErrKeyQuotaRelease{TenantID: tenantID, Err: err}
	}
	return nil
}
