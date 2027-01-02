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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
	"unicode/utf8"
)

// NonceSize is the length of an issued nonce in bytes.
const NonceSize = 32

// DefaultLifetime is the lifetime of an issued nonce when WithLifetime sets
// none.
const DefaultLifetime = 2 * time.Minute

// nonceSegment holds the issued nonces under a tenant's key prefix.
const nonceSegment = "/challenge/nonce/"

// sweepPerIssue is how many of the tenant's records Issue examines for
// expiry each time it stores a nonce. Each issue adds one record and
// examines this many from a random place, so expired records stay a
// fraction of about 1/(sweepPerIssue-1) of the live ones.
const sweepPerIssue = 8

// A nonce's expiry is part of the record, so it is fixed before the time the
// store takes for the write is known, and that time is taken from the
// lifetime. When a write took too much of it, Issue writes the record again
// with a later start.
const (
	// storeAttempts is how often Issue writes a record before it refuses
	// to hand out a nonce from a store that is too slow.
	storeAttempts = 4
	// writeShare bounds what the write may take to 1/writeShare of the
	// lifetime.
	writeShare = 10
)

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
	// so a refusal tells nothing about other callers' nonces. So does a
	// nonce whose expired record was removed before the use began:
	// nothing is left that says it was issued.
	ErrUnknownNonce = errors.New("attestation challenge: the nonce was not issued to this caller")

	// ErrNonceUsed reports a nonce that was used before and has not
	// expired since.
	ErrNonceUsed = errors.New("attestation challenge: the nonce was already used")

	// ErrNonceExpired reports a nonce used after its lifetime, whether or
	// not it was used before.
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
	// ExpiresAt is the first instant the nonce is no longer accepted:
	// exactly one configured lifetime after IssuedAt, which is read directly
	// before the write that stores the nonce as it is returned. That write
	// takes up to a tenth of the lifetime, so at least nine tenths, and never
	// more than the whole, are left when it is done.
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

// WithLifetime sets the lifetime of a nonce. It counts from directly before
// the write that stores the nonce as Issue returns it, so the time the store
// takes for that write is part of it: up to a tenth of the lifetime, and a
// slower write is not accepted.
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

// Issue draws a new nonce for the tenant, bound to binding. Its lifetime
// counts from directly before the write that stores it as it is returned
// (Nonce.IssuedAt). A write that takes more than a tenth of the lifetime is
// made again with a new start, so a slow write takes no more than that tenth
// from the caller; a store that is too slow each time is an error.
func (i *Issuer) Issue(ctx context.Context, tenant string, binding Binding) (*Nonce, error) {
	if err := validate(tenant, binding); err != nil {
		return nil, err
	}
	// Reclaim expired records before the nonce is stored: the cleanup
	// neither meets it nor takes from its lifetime.
	i.sweepSome(ctx, tenant)
	value := make([]byte, NonceSize)
	if _, err := rand.Read(value); err != nil {
		return nil, fmt.Errorf("attestation challenge: draw nonce: %w", err)
	}
	rec, err := i.put(ctx, nonceKey(tenant, value), binding)
	if err != nil {
		return nil, err
	}
	return &Nonce{Value: value, IssuedAt: rec.IssuedAt, ExpiresAt: rec.ExpiresAt}, nil
}

// put stores a new nonce record under key and returns it once a write took
// no more than its share of the lifetime, by the monotonic clock of the process
// and by the Issuer's clock. Nobody knows the nonce yet, so writing the record
// again changes nothing a caller has seen.
func (i *Issuer) put(ctx context.Context, key string, binding Binding) (*record, error) {
	var stored []byte
	for range storeAttempts {
		began := time.Now()
		start := i.now()
		issued := start.UTC()
		rec := record{Binding: binding, IssuedAt: issued, ExpiresAt: issued.Add(i.lifetime)}
		data, err := json.Marshal(rec)
		if err != nil {
			return nil, err
		}
		if err := i.write(ctx, key, stored, data); err != nil {
			return nil, err
		}
		// Three intervals, because the wall clock may be set during the write.
		// The first two say how long the store took: by the process's
		// monotonic clock, whatever clock is configured, and by the
		// configured one, with its monotonic reading where it has one. The
		// third, by the wall clock alone, says how much of the lifetime is
		// gone for whoever judges the stored expiry: more than one lifetime
		// is left when it is negative.
		done := i.now()
		if i.inShare(time.Since(began)) && i.inShare(done.Sub(start)) && i.inShare(done.Round(0).Sub(start.Round(0))) {
			return &rec, nil
		}
		stored = data
	}
	return nil, errors.New("attestation challenge: store nonce: the store is too slow for the lifetime")
}

// inShare reports whether took is an interval a write may take.
func (i *Issuer) inShare(took time.Duration) bool {
	return took >= 0 && took <= i.lifetime/writeShare
}

// write replaces the record stored under key with next, or creates it when
// stored is nil or a sweep removed it because the write that stored it
// outlasted its lifetime.
func (i *Issuer) write(ctx context.Context, key string, stored, next []byte) error {
	if stored != nil {
		swapped, err := i.store.CompareAndSwap(ctx, key, stored, next)
		if err != nil {
			return fmt.Errorf("attestation challenge: store nonce: %w", err)
		}
		if swapped {
			return nil
		}
	}
	created, err := i.store.PutIfAbsent(ctx, key, next)
	if err != nil {
		return fmt.Errorf("attestation challenge: store nonce: %w", err)
	}
	if !created {
		// 256 random bits never collide; a stored key means the
		// random source is broken.
		return errors.New("attestation challenge: the drawn nonce is already stored")
	}
	return nil
}

// Use accepts value once, when it was issued to the tenant and binding
// and its use is recorded before it expires, and returns the nonce as
// issued. A refused use does not spend the nonce, except one whose
// record was written only as the nonce expired, or was written although the
// store reported an error: that nonce is spent and refused.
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
	// Expiry comes first: a late write marks a nonce used whose use was
	// refused, and that nonce has expired.
	if !i.now().Before(rec.ExpiresAt) {
		return nil, ErrNonceExpired
	}
	if rec.Used {
		return nil, ErrNonceUsed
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
		return nil, i.lostUse(ctx, key)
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

// lostUse says why the record under key, read as an unused nonce of the
// caller, could not be marked used: another use was first, or the nonce
// expired and its record was removed.
func (i *Issuer) lostUse(ctx context.Context, key string) error {
	data, found, err := i.store.Get(ctx, key)
	if err != nil {
		return fmt.Errorf("attestation challenge: read nonce: %w", err)
	}
	if !found {
		// Only an expired record is ever removed.
		return ErrNonceExpired
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil {
		return fmt.Errorf("attestation challenge: decode stored nonce: %w", err)
	}
	if !i.now().Before(rec.ExpiresAt) {
		return ErrNonceExpired
	}
	if rec.Used {
		return ErrNonceUsed
	}
	return errors.New("attestation challenge: mark nonce used: the store refused the write of an unused nonce")
}

// Sweep removes every record of the tenant's nonces that has expired,
// used or never presented, and returns how many it removed. Issue
// reclaims a few on each call; Sweep reclaims them all, for a periodic
// task: it returns without an error only after a pass over the records that
// found none expired and left none that expired before the pass ended. A
// cancelled context stops it with the context's error, joined to the store's
// when a step failed as well. A removed nonce is
// still refused: Use reports it unknown.
func (i *Issuer) Sweep(ctx context.Context, tenant string) (int, error) {
	if err := validateTenant(tenant); err != nil {
		return 0, err
	}
	removed := 0
	for {
		pass, err := i.sweepAll(ctx, tenant)
		removed += pass.removed
		// A context cancelled during the last step of the pass is met by no
		// later one, and the store may have failed that step with an error of
		// its own: the caller gets both.
		ctxErr := ctx.Err()
		switch {
		case err != nil && ctxErr != nil && !errors.Is(err, ctxErr):
			return removed, fmt.Errorf("%w: %w", err, ctxErr)
		case err != nil:
			return removed, err
		case ctxErr != nil:
			return removed, fmt.Errorf("attestation challenge: remove expired nonces: %w", ctxErr)
		}
		if pass.expired == 0 && (pass.next.IsZero() || i.now().Before(pass.next)) {
			return removed, nil
		}
	}
}

// sweepPass is what one pass over a tenant's records did.
type sweepPass struct {
	// expired is how many records the pass found expired, and removed how
	// many of them it removed; the others were removed or changed by another
	// node.
	expired, removed int
	// next is the earliest expiry of the records the pass left in place;
	// zero when it left none that expires.
	next time.Time
}

// sweepAll makes one pass over the tenant's records and removes the expired
// ones.
func (i *Issuer) sweepAll(ctx context.Context, tenant string) (sweepPass, error) {
	var pass sweepPass
	keys, err := i.list(ctx, tenant)
	if err != nil {
		return pass, err
	}
	for _, key := range keys {
		rec, err := i.reclaim(ctx, key)
		if err != nil {
			return pass, err
		}
		if rec.expired {
			pass.expired++
		}
		if rec.removed {
			pass.removed++
		}
		if !rec.expires.IsZero() && (pass.next.IsZero() || rec.expires.Before(pass.next)) {
			pass.next = rec.expires
		}
	}
	return pass, nil
}

// sweepSome examines sweepPerIssue of the tenant's records, from a random
// place in the listing on, and removes the expired ones. It is best effort:
// what it leaves, a later issue or Sweep removes.
func (i *Issuer) sweepSome(ctx context.Context, tenant string) {
	keys, err := i.list(ctx, tenant)
	if err != nil || len(keys) == 0 {
		return
	}
	// Drawn from the whole listing, so every record can be reached.
	start, err := rand.Int(rand.Reader, big.NewInt(int64(len(keys))))
	if err != nil {
		return
	}
	for n := range min(sweepPerIssue, len(keys)) {
		if _, err := i.reclaim(ctx, keys[(int(start.Int64())+n)%len(keys)]); err != nil {
			return
		}
	}
}

// list returns the keys of the tenant's nonce records.
func (i *Issuer) list(ctx context.Context, tenant string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("attestation challenge: list nonces: %w", err)
	}
	keys, err := i.store.List(ctx, tenant+nonceSegment)
	if err != nil {
		return nil, fmt.Errorf("attestation challenge: list nonces: %w", err)
	}
	return keys, nil
}

// reclaimed is what reclaim did with one record.
type reclaimed struct {
	// expired is true when the record was found expired, removed when it was
	// removed here.
	expired, removed bool
	// expires is when a nonce that was left in place expires; zero when none
	// was.
	expires time.Time
}

// reclaim removes the record under key when it has expired, and reports what
// it found and did. A record is removed only while it still holds the value
// it was read with; one that changed in between, as by a use, is read and
// judged again. A record that is not a nonce with an expiry is left alone.
func (i *Issuer) reclaim(ctx context.Context, key string) (reclaimed, error) {
	var out reclaimed
	var refused []byte
	for {
		if err := ctx.Err(); err != nil {
			return out, fmt.Errorf("attestation challenge: remove expired nonce: %w", err)
		}
		data, found, err := i.store.Get(ctx, key)
		if err != nil {
			return out, fmt.Errorf("attestation challenge: read nonce: %w", err)
		}
		if !found {
			return out, nil
		}
		var rec record
		if json.Unmarshal(data, &rec) != nil || rec.ExpiresAt.IsZero() {
			return out, nil
		}
		if i.now().Before(rec.ExpiresAt) {
			out.expires = rec.ExpiresAt
			return out, nil
		}
		out.expired = true
		if refused != nil && bytes.Equal(data, refused) {
			return out, errors.New("attestation challenge: remove expired nonce: the store refused to remove an unchanged record")
		}
		deleted, err := i.store.CompareAndDelete(ctx, key, data)
		if err != nil {
			return out, fmt.Errorf("attestation challenge: remove expired nonce: %w", err)
		}
		if deleted {
			out.removed = true
			return out, nil
		}
		refused = data
	}
}

// validateTenant checks that tenant can be a key prefix.
func validateTenant(tenant string) error {
	if tenant == "" || strings.ContainsAny(tenant, "/\x00") || tenant == "." || tenant == ".." {
		return ErrInvalidTenant
	}
	return nil
}

// validate checks the tenant name and the binding.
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
