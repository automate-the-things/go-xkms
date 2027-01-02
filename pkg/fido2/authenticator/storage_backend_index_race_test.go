// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package authenticator

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestBackendStorage_IndexBuildKeepsConcurrentChanges proves the index build
// does not bring back what a caller removed or replaced after the build read
// it. Each case holds the build at its second record, when the first one is
// already read, and changes the first one.
func TestBackendStorage_IndexBuildKeepsConcurrentChanges(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(t *testing.T, s *BackendStorage)
		check  func(t *testing.T, s *BackendStorage)
	}{
		{
			name: "delete",
			change: func(t *testing.T, s *BackendStorage) {
				require.NoError(t, s.Delete([]byte{1}))
			},
			check: func(t *testing.T, s *BackendStorage) {
				require.False(t, s.HasCredentialsForRP("first.example"), "a deleted credential came back")
				require.False(t, s.HasDiscoverableForRP("first.example", false))
				require.True(t, s.HasDiscoverableForRP("second.example", false))
			},
		},
		{
			name: "clear",
			change: func(t *testing.T, s *BackendStorage) {
				require.NoError(t, s.Clear())
			},
			check: func(t *testing.T, s *BackendStorage) {
				require.False(t, s.HasCredentialsForRP("first.example"), "a cleared credential came back")
				require.False(t, s.HasCredentialsForRP("second.example"))
			},
		},
		{
			name: "delete and store again",
			change: func(t *testing.T, s *BackendStorage) {
				require.NoError(t, s.Delete([]byte{1}))
				require.NoError(t, s.Store(createTestCredential(t, []byte{1}, "first.example", false)))
			},
			check: func(t *testing.T, s *BackendStorage) {
				require.True(t, s.HasCredentialsForRP("first.example"))
				require.False(t, s.HasDiscoverableForRP("first.example", false), "the build replaced a newer entry")
				require.True(t, s.HasDiscoverableForRP("second.example", false))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reached := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			var secondKey string

			backend := &hookBackend{mockBackend: newMockBackend()}
			firstKey := putStoredCredential(t, backend.mockBackend, createTestCredential(t, []byte{1}, "first.example", true))
			secondKey = putStoredCredential(t, backend.mockBackend, createTestCredential(t, []byte{2}, "second.example", true))
			backend.keys = []string{firstKey, secondKey}
			backend.onGet = func(key string) error {
				if key == secondKey {
					once.Do(func() {
						close(reached)
						<-release
					})
				}
				return nil
			}

			s, err := NewBackendStorage(backend, "test/")
			require.NoError(t, err)
			defer func() { _ = s.Close() }()

			<-reached
			func() {
				defer close(release)
				tc.change(t, s)
			}()
			s.WaitForIndex()

			require.True(t, s.IndexReady())
			tc.check(t, s)
		})
	}
}
