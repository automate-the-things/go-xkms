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

package keyrelease

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// NonceSize is the size of a release challenge nonce
// (docs/attested-key-release/engineering.md section 3).
const NonceSize = 32

// DefaultChallengeLifetime is how long an unused nonce stays valid when
// NewChallengeStore is given no lifetime.
const DefaultChallengeLifetime = 5 * time.Minute

var (
	// ErrReleaseNonceInvalid is returned when a nonce is unknown, used,
	// expired, or was issued to another caller or for another key
	// (section 10, decision step 3).
	ErrReleaseNonceInvalid = errors.New("keyrelease: release nonce invalid")

	// ErrChallengeUnbound is returned when a challenge is asked for
	// without a tenant, caller or key to bind it to.
	ErrChallengeUnbound = errors.New("keyrelease: a challenge needs a tenant, a caller and a key")
)

// Challenge is an issued release nonce.
type Challenge struct {
	Nonce     []byte
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// challengeEntry is the binding an issued nonce was given.
type challengeEntry struct {
	tenant, caller, keyID string
	nonce                 []byte
	issuedAt, expiresAt   time.Time
}

// ChallengeStore issues single-use release nonces bound to a tenant, a
// caller and a key, and consumes them. It is safe for concurrent use.
type ChallengeStore struct {
	mu       sync.Mutex
	entries  map[string]challengeEntry
	lifetime time.Duration
	now      func() time.Time
	random   func([]byte) error
}

// NewChallengeStore returns a store whose unused nonces lapse after
// lifetime (DefaultChallengeLifetime when zero or negative). A nil now is
// time.Now.
func NewChallengeStore(lifetime time.Duration, now func() time.Time) *ChallengeStore {
	if lifetime <= 0 {
		lifetime = DefaultChallengeLifetime
	}
	if now == nil {
		now = time.Now
	}
	return &ChallengeStore{
		entries:  make(map[string]challengeEntry),
		lifetime: lifetime,
		now:      now,
		random:   func(b []byte) error { _, err := rand.Read(b); return err },
	}
}

// Issue returns a fresh nonce bound to tenant, caller and keyID. Expired
// nonces are dropped as it goes.
func (s *ChallengeStore) Issue(tenant, caller, keyID string) (Challenge, error) {
	if strings.TrimSpace(tenant) == "" || strings.TrimSpace(caller) == "" || strings.TrimSpace(keyID) == "" {
		return Challenge{}, ErrChallengeUnbound
	}
	nonce := make([]byte, NonceSize)
	if err := s.random(nonce); err != nil {
		return Challenge{}, fmt.Errorf("keyrelease: release nonce for key %q: %w", keyID, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.sweepLocked(now)
	e := challengeEntry{
		tenant: tenant, caller: caller, keyID: keyID,
		nonce:    nonce,
		issuedAt: now, expiresAt: now.Add(s.lifetime),
	}
	s.entries[hex.EncodeToString(nonce)] = e
	return Challenge{Nonce: append([]byte(nil), nonce...), IssuedAt: e.issuedAt, ExpiresAt: e.expiresAt}, nil
}

// Consume takes nonce for one release by caller of tenant's keyID and
// returns when it was issued. The nonce is gone after the call whatever
// the outcome, so it is never presented twice. An unknown, expired or
// differently bound nonce returns ErrReleaseNonceInvalid.
func (s *ChallengeStore) Consume(tenant, caller, keyID string, nonce []byte) (time.Time, error) {
	if len(nonce) != NonceSize {
		return time.Time{}, fmt.Errorf("%w: nonce is %d bytes, want %d", ErrReleaseNonceInvalid, len(nonce), NonceSize)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	key := hex.EncodeToString(nonce)
	e, ok := s.entries[key]
	delete(s.entries, key)
	s.sweepLocked(now)
	switch {
	case !ok || subtle.ConstantTimeCompare(e.nonce, nonce) != 1:
		return time.Time{}, fmt.Errorf("%w: unknown or already used", ErrReleaseNonceInvalid)
	case !now.Before(e.expiresAt):
		return time.Time{}, fmt.Errorf("%w: expired", ErrReleaseNonceInvalid)
	case e.tenant != tenant || e.caller != caller || e.keyID != keyID:
		return time.Time{}, fmt.Errorf("%w: issued to another caller or key", ErrReleaseNonceInvalid)
	}
	return e.issuedAt, nil
}

// Len returns the number of nonces held, expired ones included until the
// next Issue or Consume drops them.
func (s *ChallengeStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func (s *ChallengeStore) sweepLocked(now time.Time) {
	for k, e := range s.entries {
		if !now.Before(e.expiresAt) {
			delete(s.entries, k)
		}
	}
}
