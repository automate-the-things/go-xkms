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

package imagekey

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Keys holds the tenant image keys. Its methods take the plaintext in and
// give it out only to wrap or unwrap a layer key: no method returns an
// image key.
type Keys interface {
	// Wrap wraps plaintext under the current version of the tenant's
	// image key name with alg, and returns that version.
	Wrap(ctx context.Context, tenant, name string, alg types.KeyWrapAlgorithm, plaintext []byte) (int, []byte, error)
	// Unwrap unwraps wrapped under version of the tenant's image key name.
	Unwrap(ctx context.Context, tenant, name string, version int, alg types.KeyWrapAlgorithm, wrapped []byte) ([]byte, error)
	// Record returns the policy record of the tenant's image key name,
	// whose release condition governs an unwrap.
	Record(ctx context.Context, tenant, name string) (*keypolicy.Record, error)
}

type storeKey struct{ tenant, name string }

type imageKey struct {
	record   keypolicy.Record
	versions [][]byte // versions[v-1] is version v
}

// MemoryStore is a Keys held in process memory, generated in it and never
// exported from it.
type MemoryStore struct {
	mu   sync.RWMutex
	keys map[storeKey]*imageKey
	now  func() time.Time
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{keys: make(map[storeKey]*imageKey), now: time.Now}
}

// KeyID is the key identifier of a tenant's image key name: its policy
// record's KeyID, which a release names.
func KeyID(tenant, name string) string {
	return "image-key/" + tenant + "/" + name
}

func validName(tenant, name string) error {
	if strings.TrimSpace(tenant) == "" {
		return ErrNoTenant
	}
	if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("%w: %q", ErrNoImageKey, name)
	}
	return nil
}

// Create generates version 1 of the tenant's image key name, a 256-bit
// AES key, with release as its release condition. A release condition is
// required: an image key whose unwrap nothing can satisfy is refused.
func (s *MemoryStore) Create(tenant, name string, release *keypolicy.ReleaseCondition) error {
	if err := validName(tenant, name); err != nil {
		return err
	}
	if release == nil {
		return fmt.Errorf("imagekey: create %s: %w", KeyID(tenant, name), ErrNoReleaseCondition)
	}
	if err := release.Validate(); err != nil {
		return fmt.Errorf("imagekey: create %s: %w", KeyID(tenant, name), err)
	}
	material, err := newKeyMaterial()
	if err != nil {
		return err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	k := storeKey{tenant, name}
	if _, ok := s.keys[k]; ok {
		clear(material)
		return fmt.Errorf("%w: %s", ErrImageKeyExists, KeyID(tenant, name))
	}
	cond := *release
	s.keys[k] = &imageKey{
		record: keypolicy.Record{
			KeyID:     KeyID(tenant, name),
			Status:    keypolicy.StatusEnabled,
			Owner:     tenant,
			CreatedAt: now.Unix(),
			UpdatedAt: now.Unix(),
			Policy:    &keypolicy.Policy{Release: &cond},
		},
		versions: [][]byte{material},
	}
	return nil
}

// Rotate adds a new current version of the tenant's image key name and
// returns it. Earlier versions still unwrap what they wrapped, so a layer
// key is rewrapped (Service.Rewrap) and no layer is re-encrypted.
func (s *MemoryStore) Rotate(tenant, name string) (int, error) {
	material, err := newKeyMaterial()
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.keys[storeKey{tenant, name}]
	if !ok {
		clear(material)
		return 0, fmt.Errorf("%w: %s", ErrImageKeyNotFound, KeyID(tenant, name))
	}
	k.versions = append(k.versions, material)
	k.record.UpdatedAt = s.now().Unix()
	return len(k.versions), nil
}

// Wrap implements Keys.
func (s *MemoryStore) Wrap(_ context.Context, tenant, name string, alg types.KeyWrapAlgorithm, plaintext []byte) (int, []byte, error) {
	if alg != types.WrapAES256KWP {
		return 0, nil, fmt.Errorf("imagekey: wrap with %q: %w", alg, ErrAlgorithmNotImplemented)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.keys[storeKey{tenant, name}]
	if !ok {
		return 0, nil, fmt.Errorf("%w: %s", ErrImageKeyNotFound, KeyID(tenant, name))
	}
	if k.record.EffectiveStatus() != keypolicy.StatusEnabled {
		return 0, nil, fmt.Errorf("%w: %s", ErrImageKeyDisabled, KeyID(tenant, name))
	}
	v := len(k.versions)
	wrapped, err := wrapKWP(k.versions[v-1], plaintext)
	if err != nil {
		return 0, nil, fmt.Errorf("imagekey: wrap under %s v%d: %w", KeyID(tenant, name), v, err)
	}
	return v, wrapped, nil
}

// Unwrap implements Keys.
func (s *MemoryStore) Unwrap(_ context.Context, tenant, name string, version int, alg types.KeyWrapAlgorithm, wrapped []byte) ([]byte, error) {
	if alg != types.WrapAES256KWP {
		return nil, fmt.Errorf("imagekey: unwrap with %q: %w", alg, ErrAlgorithmNotImplemented)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.keys[storeKey{tenant, name}]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrImageKeyNotFound, KeyID(tenant, name))
	}
	if version < 1 || version > len(k.versions) {
		return nil, fmt.Errorf("%w: %s v%d", ErrImageKeyNotFound, KeyID(tenant, name), version)
	}
	p, err := unwrapKWP(k.versions[version-1], wrapped)
	if err != nil {
		return nil, fmt.Errorf("imagekey: unwrap under %s v%d: %w", KeyID(tenant, name), version, ErrUnwrapFailed)
	}
	return p, nil
}

// Record implements Keys. The record is a copy.
func (s *MemoryStore) Record(_ context.Context, tenant, name string) (*keypolicy.Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.keys[storeKey{tenant, name}]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrImageKeyNotFound, KeyID(tenant, name))
	}
	rec := k.record
	pol := *rec.Policy
	cond := *pol.Release
	pol.Release = &cond
	rec.Policy = &pol
	return &rec, nil
}

// SetStatus sets the status of the tenant's image key name.
func (s *MemoryStore) SetStatus(tenant, name string, status keypolicy.Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.keys[storeKey{tenant, name}]
	if !ok {
		return fmt.Errorf("%w: %s", ErrImageKeyNotFound, KeyID(tenant, name))
	}
	k.record.Status = status
	k.record.UpdatedAt = s.now().Unix()
	return nil
}

func newKeyMaterial() ([]byte, error) {
	material := make([]byte, 32)
	if _, err := rand.Read(material); err != nil {
		return nil, fmt.Errorf("imagekey: generate image key: %w", err)
	}
	return material, nil
}
