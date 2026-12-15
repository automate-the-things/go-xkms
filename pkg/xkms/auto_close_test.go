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

package xkms

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// closeRecordingProvider is a key provider that records its Close calls.
type closeRecordingProvider struct {
	mockKeyProvider
	mu     sync.Mutex
	closes int
}

func (p *closeRecordingProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closes++
	return nil
}

func (p *closeRecordingProvider) closeCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closes
}

// A failed AutoInitialize must close every provider it opened in that
// attempt: the providers never reach the service, so nothing else would.
// Here the only compiled backend is a key provider, so the attempt opens it
// and then fails with ErrNoBackendsAvailable.
func TestAutoInitialize_FailureClosesOpenedProviders(t *testing.T) {
	savedRegistry := backendRegistry.Load()
	savedFactories := backendFactories.Load()
	t.Cleanup(func() {
		Reset()
		backendRegistry.Store(savedRegistry)
		backendFactories.Store(savedFactories)
	})

	var mu sync.Mutex
	var opened []*closeRecordingProvider
	backendRegistry.Store(&map[BackendType]bool{BackendPKCS8: true})
	backendFactories.Store(&map[BackendType]BackendFactory{
		BackendPKCS8: func(map[string]interface{}) (types.KeyProvider, error) {
			p := &closeRecordingProvider{mockKeyProvider: mockKeyProvider{providerType: types.BackendType(BackendPKCS8)}}
			mu.Lock()
			opened = append(opened, p)
			mu.Unlock()
			return p, nil
		},
	})

	Reset()
	err := AutoInitialize(&AutoConfig{})
	require.ErrorIs(t, err, ErrNoBackendsAvailable)
	require.Len(t, opened, 1)
	assert.Equal(t, 1, opened[0].closeCount(), "provider opened by the failed attempt must be closed")
	assert.False(t, IsInitialized())
}
