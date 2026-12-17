// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

// Package challenge issues the nonces go-xkms puts into attestation
// challenges. A nonce is drawn by the server, bound to the caller that
// asked for it, valid for a short lifetime and used once. The one use is
// recorded by a compare-and-swap in the shared store (go-qrdb in xkmsd),
// so a nonce is used once across every node of a cluster.
//
// A result appraised from a quote over such a nonce proves the state of
// the platform at the time the nonce was issued; a nonce the caller chose
// proves nothing about when the quote was taken.
package challenge

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// NonceSize is the length of an issued nonce in bytes.
const NonceSize = 32

// DefaultLifetime is how long an issued nonce can be used.
const DefaultLifetime = 2 * time.Minute

// nonceSegment holds the issued nonces under a tenant's key prefix.
const nonceSegment = "/challenge/nonce/"

// sweepPerIssue is how many of the tenant's records Issue examines for
// expiry each time it stores a nonce. Each issue adds one record and
// examines this many from a random place, so expired records stay a
// fraction of about 1/(sweepPerIssue-1) of the live ones.
const sweepPerIssue = 8

var (
	// ErrConfig is returned by New without a store or with a lifetime
	// that is not positive.
	ErrConfig = errors.New("attestation challenge: a store and a positive lifetime are required")

	// ErrInvalidTenant reports a tenant name that cannot be a key prefix.
	ErrInvalidTenant = errors.New("attestation challenge: invalid tenant name")

	// ErrInvalidBinding reports a binding without a caller, or with a
	// caller or resource that is not valid UTF-8: the stored record
	// would hold a different string than the one the nonce was issued
	// for.
	ErrInvalidBinding = errors.New("attestation challenge: the nonce must be bound to a caller, in valid UTF-8")

	// ErrUnknownNonce reports a nonce that was not issued to this tenant
	// and binding. A nonce issued to another caller gets the same error,
	// so a refusal tells nothing about other callers' nonces.
	ErrUnknownNonce = errors.New("attestation challenge: the nonce was not issued to this caller")

	// ErrNonceUsed reports a nonce that was used before.
	ErrNonceUsed = errors.New("attestation challenge: the nonce was already used")

	// ErrNonceExpired reports a nonce used after its lifetime.
	ErrNonceExpired = errors.New("attestation challenge: the nonce expired")
)

// Store is the shared key-value store the nonces are kept in. Its
// conditional writes must be atomic across every node that uses it, as
// go-qrdb's are.
type Store interface {
	// Get reads a record; found is false when none is stored.
	Get(ctx context.Context, key string) (value []byte, found bool, err error)
	// PutIfAbsent stores value only when key is absent.
	PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error)
	// CompareAndSwap replaces key's value with next only when it still
	// equals expected.
	CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error)
	// CompareAndDelete removes key only when its value still equals
	// expected.
	CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error)
	// List returns the keys that start with prefix.
	List(ctx context.Context, prefix string) ([]string, error)
}

// Binding is what a nonce is bound to. Only a use with the same binding,
// in the same tenant, is accepted.
type Binding struct {
	// Caller is the authenticated identity that asked for the nonce.
	Caller string `json:"caller"`
	// Resource is an extra binding, such as the key a release challenge
	// is for; empty when the nonce is bound to the caller alone.
	Resource string `json:"resource,omitempty"`
}

// Nonce is an issued nonce.
type Nonce struct {
	// Value is the nonce the caller puts into its evidence.
	Value []byte
	// IssuedAt is when the server issued the nonce: evidence over it was
	// produced no earlier.
	IssuedAt time.Time
	// ExpiresAt is the first instant the nonce is no longer accepted.
	ExpiresAt time.Time
}

// record is a nonce as stored.
type record struct {
	Binding   Binding   `json:"binding"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Used      bool      `json:"used,omitempty"`
}

// Issuer issues nonces and accepts each one once.
type Issuer struct {
	store    Store
	lifetime time.Duration
	now      func() time.Time
}

// Option configures an Issuer.
type Option func(*Issuer)

// WithLifetime sets how long an issued nonce can be used.
func WithLifetime(lifetime time.Duration) Option {
	return func(i *Issuer) { i.lifetime = lifetime }
}

// WithClock sets the clock the Issuer reads the time from.
func WithClock(now func() time.Time) Option {
	return func(i *Issuer) {
		if now != nil {
			i.now = now
		}
	}
}

// New returns an Issuer that keeps its nonces in store.
func New(store Store, opts ...Option) (*Issuer, error) {
	if store == nil {
		return nil, ErrConfig
	}
	issuer := &Issuer{store: store, lifetime: DefaultLifetime, now: time.Now}
	for _, opt := range opts {
		opt(issuer)
	}
	if issuer.lifetime <= 0 {
		return nil, ErrConfig
	}
	return issuer, nil
}

// Issue draws a new nonce for the tenant, bound to binding.
func (i *Issuer) Issue(ctx context.Context, tenant string, binding Binding) (*Nonce, error) {
	if err := validate(tenant, binding); err != nil {
		return nil, err
	}
	value := make([]byte, NonceSize)
	if _, err := rand.Read(value); err != nil {
		return nil, fmt.Errorf("attestation challenge: draw nonce: %w", err)
	}
	issued := i.now().UTC()
	rec := record{Binding: binding, IssuedAt: issued, ExpiresAt: issued.Add(i.lifetime)}
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	stored, err := i.store.PutIfAbsent(ctx, nonceKey(tenant, value), data)
	if err != nil {
		return nil, fmt.Errorf("attestation challenge: store nonce: %w", err)
	}
	if !stored {
		// 256 random bits never collide; a stored key means the
		// random source is broken.
		return nil, errors.New("attestation challenge: the drawn nonce is already stored")
	}
	// Reclaim expired records, used or abandoned. Cleanup is best
	// effort: the nonce is stored, and the next issue sweeps again.
	_, _ = i.sweep(ctx, tenant, int(binary.BigEndian.Uint16(value)), sweepPerIssue)
	return &Nonce{Value: value, IssuedAt: rec.IssuedAt, ExpiresAt: rec.ExpiresAt}, nil
}

// Use accepts value once, when it was issued to the tenant and binding
// and its use is recorded before it expires, and returns the nonce as
// issued. A refused use does not spend the nonce, except one whose
// record was written only as the nonce expired: that nonce is spent and
// refused.
func (i *Issuer) Use(ctx context.Context, tenant string, binding Binding, value []byte) (*Nonce, error) {
	if err := validate(tenant, binding); err != nil {
		return nil, err
	}
	if len(value) != NonceSize {
		return nil, ErrUnknownNonce
	}
	key := nonceKey(tenant, value)
	data, found, err := i.store.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("attestation challenge: read nonce: %w", err)
	}
	if !found {
		return nil, ErrUnknownNonce
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("attestation challenge: decode stored nonce: %w", err)
	}
	if rec.Binding != binding {
		return nil, ErrUnknownNonce
	}
	if rec.Used {
		return nil, ErrNonceUsed
	}
	if !i.now().Before(rec.ExpiresAt) {
		return nil, ErrNonceExpired
	}
	rec.Used = true
	next, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	swapped, err := i.store.CompareAndSwap(ctx, key, data, next)
	if err != nil {
		return nil, fmt.Errorf("attestation challenge: mark nonce used: %w", err)
	}
	if !swapped {
		// The only change a stored nonce sees is its use.
		return nil, ErrNonceUsed
	}
	// The swap committed at some instant before it returned. Read the
	// clock again: only when it is still before the expiry did the
	// commit happen in the nonce's lifetime. A store that stalled past
	// the expiry spent the nonce, but the use is not granted.
	if !i.now().Before(rec.ExpiresAt) {
		return nil, ErrNonceExpired
	}
	return &Nonce{Value: value, IssuedAt: rec.IssuedAt, ExpiresAt: rec.ExpiresAt}, nil
}


// Sweep removes every record of the tenant's nonces that has expired,
// used or never presented, and returns how many it removed. Issue
// reclaims a few on each call; Sweep reclaims them all, for a periodic
// task. A removed nonce is still refused: Use reports it unknown.
func (i *Issuer) Sweep(ctx context.Context, tenant string) (int, error) {
	return i.sweep(ctx, tenant, 0, -1)
}

// sweep examines up to examine records of the tenant (all when
// negative), from position start of the listing on, and removes the
// expired ones. A record is removed only while it still holds the value
// it was read with, and a record that does not decode is left alone.
func (i *Issuer) sweep(ctx context.Context, tenant string, start, examine int) (int, error) {
	if err := validateTenant(tenant); err != nil {
		return 0, err
	}
	keys, err := i.store.List(ctx, tenant+nonceSegment)
	if err != nil {
		return 0, fmt.Errorf("attestation challenge: list nonces: %w", err)
	}
	if examine < 0 || examine > len(keys) {
		examine = len(keys)
	}
	removed := 0
	for n := range examine {
		key := keys[(start%len(keys)+n)%len(keys)]
		data, found, err := i.store.Get(ctx, key)
		if err != nil {
			return removed, fmt.Errorf("attestation challenge: read nonce: %w", err)
		}
		if !found {
			continue
		}
		var rec record
		if json.Unmarshal(data, &rec) != nil || i.now().Before(rec.ExpiresAt) {
			continue
		}
		deleted, err := i.store.CompareAndDelete(ctx, key, data)
		if err != nil {
			return removed, fmt.Errorf("attestation challenge: remove expired nonce: %w", err)
		}
		if deleted {
			removed++
		}
	}
	return removed, nil
}

// validate checks the tenant name and the binding.
// validateTenant checks that tenant can be a key prefix.
func validateTenant(tenant string) error {
	if tenant == "" || strings.ContainsAny(tenant, "/\x00") || tenant == "." || tenant == ".." {
		return ErrInvalidTenant
	}
	return nil
}

func validate(tenant string, binding Binding) error {
	if err := validateTenant(tenant); err != nil {
		return err
	}
	if binding.Caller == "" {
		return ErrInvalidBinding
	}
	// encoding/json replaces invalid UTF-8 with U+FFFD, so such a
	// binding would be stored as another string.
	if !utf8.ValidString(binding.Caller) || !utf8.ValidString(binding.Resource) {
		return ErrInvalidBinding
	}
	return nil
}

// nonceKey is the key the nonce value of tenant is stored under.
func nonceKey(tenant string, value []byte) string {
	return tenant + nonceSegment + hex.EncodeToString(value)
}
