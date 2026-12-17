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

package appraisaltest

import (
	"bytes"
	"context"
	"strings"
	"sync"
)

// MemoryStore is an in-memory appraisal.AtomicResultStore. Fail, when set,
// makes every operation return it. Moved from go-quicbaas
// pkg/service/attestationtest.
type MemoryStore struct {
	mu      sync.Mutex
	records map[string][]byte

	// Fail is returned by every operation when non-nil.
	Fail error
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{records: map[string][]byte{}}
}

// Put writes a record.
func (m *MemoryStore) Put(_ context.Context, key string, value []byte) error {
	if m.Fail != nil {
		return m.Fail
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[key] = append([]byte(nil), value...)
	return nil
}

// Get reads a record.
func (m *MemoryStore) Get(_ context.Context, key string) ([]byte, bool, error) {
	if m.Fail != nil {
		return nil, false, m.Fail
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.records[key]
	return append([]byte(nil), v...), ok, nil
}

// Scan returns every record under prefix.
func (m *MemoryStore) Scan(_ context.Context, prefix string) (map[string][]byte, error) {
	if m.Fail != nil {
		return nil, m.Fail
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string][]byte{}
	for k, v := range m.records {
		if strings.HasPrefix(k, prefix) {
			out[k] = append([]byte(nil), v...)
		}
	}
	return out, nil
}

// Delete removes a record.
func (m *MemoryStore) Delete(_ context.Context, key string) error {
	if m.Fail != nil {
		return m.Fail
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.records, key)
	return nil
}

// PutIfAbsent stores value only when key is absent.
func (m *MemoryStore) PutIfAbsent(_ context.Context, key string, value []byte) (bool, error) {
	if m.Fail != nil {
		return false, m.Fail
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.records[key]; ok {
		return false, nil
	}
	m.records[key] = append([]byte(nil), value...)
	return true, nil
}

// CompareAndSwap replaces key's value with next only when it still equals
// expected. An absent key stays absent.
func (m *MemoryStore) CompareAndSwap(_ context.Context, key string, expected, next []byte) (bool, error) {
	if m.Fail != nil {
		return false, m.Fail
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.records[key]
	if !ok || !bytes.Equal(current, expected) {
		return false, nil
	}
	m.records[key] = append([]byte(nil), next...)
	return true, nil
}
