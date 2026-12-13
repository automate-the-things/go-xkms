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

package config

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDeviceSharePolicySource is a connected backend that serves one signed
// statement, or fails as an unreachable one does.
type fakeDeviceSharePolicySource struct {
	signed SignedDeviceSharePolicy
	err    error
	calls  int
}

func (f *fakeDeviceSharePolicySource) FetchDeviceSharePolicy(context.Context) ([]byte, []byte, error) {
	f.calls++
	if f.err != nil {
		return nil, nil, f.err
	}
	return f.signed.Payload, f.signed.Signature, nil
}

// In remote mode the host fetches its backend's signed statement into the
// offline cache (#2628): only a statement that verifies under the SO's
// anchor replaces the cache, and an unreachable backend leaves the last
// verified statement in force.
func TestRefreshDeviceSharePolicyCache(t *testing.T) {
	ctx := context.Background()
	pub, priv := newBackendKey(t)
	anchored := &PolicySection{
		DeviceSharePolicyKey:    base64.StdEncoding.EncodeToString(pub),
		DeviceSharePolicyTenant: "tenant-a",
	}
	issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	t.Run("no anchor: nothing is fetched", func(t *testing.T) {
		dir := t.TempDir()
		src := &fakeDeviceSharePolicySource{signed: signStatement(t, backendStatement("tenant-a", issued), priv)}
		require.NoError(t, RefreshDeviceSharePolicyCache(ctx, &PolicySection{}, dir, src))
		require.NoError(t, RefreshDeviceSharePolicyCache(ctx, nil, dir, src))
		assert.Zero(t, src.calls)
		_, err := os.Stat(DeviceSharePolicyCachePath(dir))
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("broken anchor: refused before fetching", func(t *testing.T) {
		src := &fakeDeviceSharePolicySource{}
		err := RefreshDeviceSharePolicyCache(ctx, &PolicySection{DeviceSharePolicyTenant: "tenant-a"}, t.TempDir(), src)
		require.ErrorIs(t, err, ErrDeviceSharePolicyAnchorInvalid)
		assert.Zero(t, src.calls)
	})

	t.Run("anchored without a backend: unavailable", func(t *testing.T) {
		err := RefreshDeviceSharePolicyCache(ctx, anchored, t.TempDir(), nil)
		require.ErrorIs(t, err, ErrDeviceSharePolicyUnavailable)
	})

	t.Run("the backend's statement is cached and resolves", func(t *testing.T) {
		dir := t.TempDir()
		stmt := backendStatement("tenant-a", issued)
		src := &fakeDeviceSharePolicySource{signed: signStatement(t, stmt, priv)}
		require.NoError(t, RefreshDeviceSharePolicyCache(ctx, anchored, dir, src))
		assert.Equal(t, 1, src.calls)

		got, err := ResolveBackendDeviceSharePolicy(anchored, dir)
		require.NoError(t, err)
		assert.Equal(t, stmt.Policy, *got)

		// Fetching the same statement again is not a rollback.
		require.NoError(t, RefreshDeviceSharePolicyCache(ctx, anchored, dir, src))
	})

	t.Run("offline: the last verified statement stays in force", func(t *testing.T) {
		dir := t.TempDir()
		stmt := backendStatement("tenant-a", issued)
		require.NoError(t, RefreshDeviceSharePolicyCache(ctx, anchored, dir,
			&fakeDeviceSharePolicySource{signed: signStatement(t, stmt, priv)}))

		unreachable := errors.New("backend unreachable")
		err := RefreshDeviceSharePolicyCache(ctx, anchored, dir, &fakeDeviceSharePolicySource{err: unreachable})
		require.ErrorIs(t, err, ErrDeviceSharePolicyUnavailable)
		require.ErrorIs(t, err, unreachable)

		got, err := ResolveBackendDeviceSharePolicy(anchored, dir)
		require.NoError(t, err)
		assert.Equal(t, stmt.Policy, *got)
	})

	t.Run("a statement the anchor does not verify never replaces the cache", func(t *testing.T) {
		dir := t.TempDir()
		stmt := backendStatement("tenant-a", issued)
		require.NoError(t, RefreshDeviceSharePolicyCache(ctx, anchored, dir,
			&fakeDeviceSharePolicySource{signed: signStatement(t, stmt, priv)}))

		_, otherPriv := newBackendKey(t)
		looser := backendStatement("tenant-a", issued.Add(time.Hour))
		looser.Policy.AllowUnattestableDevices = true
		for name, signed := range map[string]SignedDeviceSharePolicy{
			"another key":    signStatement(t, looser, otherPriv),
			"another tenant": signStatement(t, backendStatement("tenant-b", issued.Add(time.Hour)), priv),
			"an older one":   signStatement(t, backendStatement("tenant-a", issued.Add(-time.Hour)), priv),
		} {
			err := RefreshDeviceSharePolicyCache(ctx, anchored, dir, &fakeDeviceSharePolicySource{signed: signed})
			require.Error(t, err, name)
		}

		got, err := ResolveBackendDeviceSharePolicy(anchored, dir)
		require.NoError(t, err)
		assert.Equal(t, stmt.Policy, *got)
	})

	t.Run("a newer statement replaces the cache", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, RefreshDeviceSharePolicyCache(ctx, anchored, dir,
			&fakeDeviceSharePolicySource{signed: signStatement(t, backendStatement("tenant-a", issued), priv)}))

		newer := backendStatement("tenant-a", issued.Add(time.Hour))
		newer.Policy.AllowSecretExport = false
		require.NoError(t, RefreshDeviceSharePolicyCache(ctx, anchored, dir,
			&fakeDeviceSharePolicySource{signed: signStatement(t, newer, priv)}))

		got, err := ResolveBackendDeviceSharePolicy(anchored, dir)
		require.NoError(t, err)
		assert.False(t, got.AllowSecretExport)
	})
}
