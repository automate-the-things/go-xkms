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

package storage

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// staleBackend misses every key on Get and finds it on GetLinearizable.
type staleBackend struct{ Backend }

func (staleBackend) Get(context.Context, string) ([]byte, error) { return nil, ErrNotFound }

func (b staleBackend) GetLinearizable(ctx context.Context, key string) ([]byte, error) {
	return b.Backend.Get(ctx, key)
}

func TestPrefixBackend_GetLinearizable(t *testing.T) {
	ctx := t.Context()
	inner := NewMemory()
	require.NoError(t, inner.Put(ctx, "ns/key", []byte("value")))

	for name, backend := range map[string]Backend{"forwarded": staleBackend{inner}, "store without it": inner} {
		t.Run(name, func(t *testing.T) {
			view, err := NewPrefixBackend(backend, "ns/")
			require.NoError(t, err)

			value, err := view.GetLinearizable(ctx, "key")
			require.NoError(t, err)
			assert.Equal(t, []byte("value"), value)
			_, err = view.GetLinearizable(ctx, "absent")
			require.ErrorIs(t, err, ErrNotFound)
		})
	}
}
