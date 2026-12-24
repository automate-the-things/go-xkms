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
	"runtime"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TestInitialize_ConcurrentReaderSeesAFullyBuiltService pins that the
// singleton is published under the lock Get reads it under: readers running
// concurrently with Initialize (run under -race) see either no service or
// one whose key-use audit sink is already installed.
func TestInitialize_ConcurrentReaderSeesAFullyBuiltService(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	factory, ok := GetBackendFactory(BackendSoftware)
	require.True(t, ok)
	software, err := factory(map[string]interface{}{"key_dir": "memory"})
	require.NoError(t, err)
	b, err := New(&BackendConfig{Backend: software, CertStorage: storage.New()})
	require.NoError(t, err)

	const readers = 4
	start := make(chan struct{})
	var wg sync.WaitGroup
	seen := make([]*XKMSService, readers)
	for i := range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for {
				if svc, err := Get(); err == nil {
					seen[i] = svc
					return
				}
				runtime.Gosched()
			}
		}()
	}
	close(start)
	require.NoError(t, Initialize(&ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]Backend{"software": b},
		DefaultBackend: "software",
	}))
	wg.Wait()
	for i, svc := range seen {
		require.NotNil(t, svc, "reader %d", i)
		require.NotNil(t, svc.keyUseAudit.load(), "reader %d saw a service without its audit sink", i)
	}
}
