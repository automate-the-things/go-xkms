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

package qrdb

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// consistencyRecorder records the consistency of the last Get.
type consistencyRecorder struct {
	*mockKVClient
	last transport.ConsistencyLevel
}

func (c *consistencyRecorder) Get(ctx context.Context, key string, opts ...transport.ReadOption) ([]byte, error) {
	c.last = transport.ResolveReadOptions(opts...).Consistency
	return c.mockKVClient.Get(ctx, key, opts...)
}

func TestBackend_GetLinearizable(t *testing.T) {
	ctx := t.Context()
	client := &consistencyRecorder{mockKVClient: newMockKVClient()}
	backend := NewBackend(client)
	require.NoError(t, backend.Put(ctx, "key", []byte("value")))

	value, err := backend.GetLinearizable(ctx, "key")
	require.NoError(t, err)
	assert.Equal(t, []byte("value"), value)
	assert.Equal(t, transport.ConsistencyLinearizable, client.last)

	_, err = backend.Get(ctx, "key")
	require.NoError(t, err)
	assert.Equal(t, transport.ConsistencyFollower, client.last, "Get stays a follower read")

	_, err = backend.GetLinearizable(ctx, "absent")
	require.ErrorIs(t, err, ErrNotFound)

	client.getErr = errors.New("no leader")
	_, err = backend.GetLinearizable(ctx, "absent")
	require.ErrorIs(t, err, client.getErr)
	assert.NotErrorIs(t, err, ErrNotFound)
}

func TestBackend_GetLinearizable_CallContext(t *testing.T) {
	refused := errors.New("no service principal")
	backend := NewBackend(newMockKVClient(), WithCallContext(func(context.Context) (context.Context, error) {
		return nil, refused
	}))
	_, err := backend.GetLinearizable(t.Context(), "key")
	require.ErrorIs(t, err, refused)
}

// TestBackend_GetLinearizable_Embedded runs the read against a real engine.
func TestBackend_GetLinearizable_Embedded(t *testing.T) {
	backend, err := NewMemory()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, backend.Close()) })
	require.NoError(t, backend.Put(t.Context(), "key", []byte("value")))

	value, err := backend.GetLinearizable(t.Context(), "key")
	require.NoError(t, err)
	assert.Equal(t, []byte("value"), value)
	_, err = backend.GetLinearizable(t.Context(), "absent")
	require.ErrorIs(t, err, ErrNotFound)
}
