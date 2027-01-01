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

package boundkey

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func TestExact(t *testing.T) {
	assert.False(t, Exact(context.Background()))
	ctx, cancel := context.WithCancel(WithExact(context.Background()))
	defer cancel()
	assert.True(t, Exact(ctx), "a derived context keeps the request")
}

func TestCurrent(t *testing.T) {
	assert.False(t, Current(context.Background()))
	assert.False(t, Current(WithExact(context.Background())), "the requests are separate")
	ctx := WithCurrent(WithExact(context.Background()))
	assert.True(t, Current(ctx))
	assert.True(t, Exact(ctx), "one context carries both requests")
}

func TestIdentity(t *testing.T) {
	id := []byte{1, 2, 3}
	entry := &types.KeyAttributes{CN: "listed"}
	Mark(entry, id)
	id[0] = 9
	copied := *entry
	got, ok := Identity(&copied)
	require.True(t, ok, "a copy of the entry keeps the identity")
	assert.Equal(t, []byte{1, 2, 3}, got)

	entry.SealData.Clear()
	_, ok = Identity(entry)
	assert.True(t, ok, "an identity is not a secret to clear")

	empty := &types.KeyAttributes{}
	Mark(empty, nil)
	for name, attrs := range map[string]*types.KeyAttributes{
		"no attributes":     nil,
		"unmarked":          {CN: "listed"},
		"an empty identity": empty,
		"a sealed payload":  {SealData: types.NewSealData([]byte{1, 2, 3})},
	} {
		_, ok := Identity(attrs)
		assert.False(t, ok, name)
	}
}
