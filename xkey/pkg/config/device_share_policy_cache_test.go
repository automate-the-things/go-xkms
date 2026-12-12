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
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/xkey/pkg/pairing"
)

// signStatement signs stmt as the backend would: Ed25519 over the JSON
// payload, carried byte for byte in the cache.
func signStatement(t *testing.T, stmt DeviceSharePolicyStatement, key ed25519.PrivateKey) SignedDeviceSharePolicy {
	t.Helper()
	payload, err := json.Marshal(stmt)
	require.NoError(t, err)
	return SignedDeviceSharePolicy{Payload: payload, Signature: ed25519.Sign(key, payload)}
}

func newBackendKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return pub, priv
}

func backendStatement(tenant string, issued time.Time) DeviceSharePolicyStatement {
	return DeviceSharePolicyStatement{
		Tenant:   tenant,
		IssuedAt: issued.UTC(),
		Policy: DeviceSharePolicy{
			AllowedApplications: []pairing.AllowedApplication{
				{PackageName: "com.automatethethings.xkey", SigningDigests: []string{"ab"}},
			},
			AllowSecretExport: true,
		},
	}
}

func TestDeviceSharePolicyCache_RoundTripsASignedPolicy(t *testing.T) {
	pub, priv := newBackendKey(t)
	path := DeviceSharePolicyCachePath(t.TempDir())
	stmt := backendStatement("tenant-a", time.Now())

	require.NoError(t, SaveDeviceSharePolicyCache(path, signStatement(t, stmt, priv), pub, "tenant-a"))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	got, err := LoadDeviceSharePolicyCache(path, pub, "tenant-a")
	require.NoError(t, err)
	assert.Equal(t, stmt.Tenant, got.Tenant)
	assert.True(t, stmt.IssuedAt.Equal(got.IssuedAt))
	assert.Equal(t, stmt.Policy, got.Policy)
}

func TestDeviceSharePolicyCache_MissingCacheIsReported(t *testing.T) {
	pub, _ := newBackendKey(t)
	_, err := LoadDeviceSharePolicyCache(DeviceSharePolicyCachePath(t.TempDir()), pub, "tenant-a")
	require.ErrorIs(t, err, ErrDeviceSharePolicyCacheMissing)
	require.ErrorIs(t, err, os.ErrNotExist)
}

// A cache the backend did not sign, or signed for another tenant, never
// becomes the host's policy: neither on save nor on load.
func TestDeviceSharePolicyCache_RefusesWhatTheBackendDidNotSign(t *testing.T) {
	pub, priv := newBackendKey(t)
	_, otherPriv := newBackendKey(t)
	stmt := backendStatement("tenant-a", time.Now())

	loosened := signStatement(t, stmt, priv)
	loosenedStmt := stmt
	loosenedStmt.Policy.AllowUnattestableDevices = true
	loosened.Payload, _ = json.Marshal(loosenedStmt)

	cases := []struct {
		name   string
		signed SignedDeviceSharePolicy
		key    ed25519.PublicKey
		tenant string
		want   error
	}{
		{"other signer", signStatement(t, stmt, otherPriv), pub, "tenant-a", ErrDeviceSharePolicySignature},
		{"payload changed after signing", loosened, pub, "tenant-a", ErrDeviceSharePolicySignature},
		{"no signature", SignedDeviceSharePolicy{Payload: signStatement(t, stmt, priv).Payload}, pub, "tenant-a", ErrDeviceSharePolicySignature},
		{"no backend key", signStatement(t, stmt, priv), nil, "tenant-a", ErrDeviceSharePolicySignature},
		{"other tenant", signStatement(t, stmt, priv), pub, "tenant-b", ErrDeviceSharePolicyCacheInvalid},
		{"no tenant expected", signStatement(t, stmt, priv), pub, "", ErrDeviceSharePolicyCacheInvalid},
		{"no issue time", signStatement(t, DeviceSharePolicyStatement{Tenant: "tenant-a"}, priv), pub, "tenant-a", ErrDeviceSharePolicyCacheInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := DeviceSharePolicyCachePath(t.TempDir())
			err := SaveDeviceSharePolicyCache(path, tc.signed, tc.key, tc.tenant)
			require.ErrorIs(t, err, tc.want)
			_, statErr := os.Stat(path)
			require.ErrorIs(t, statErr, os.ErrNotExist, "a refused policy is never written")

			// The same envelope planted on disk is refused on load.
			data, err := json.Marshal(tc.signed)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, data, 0600))
			_, err = LoadDeviceSharePolicyCache(path, tc.key, tc.tenant)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

func TestDeviceSharePolicyCache_RefusesAMalformedCache(t *testing.T) {
	pub, priv := newBackendKey(t)
	dir := t.TempDir()

	unknownField := []byte(`{"tenant":"tenant-a","issued_at":"2026-12-10T00:00:00Z","policy":{},"extra":true}`)
	for name, data := range map[string][]byte{
		"not json":            []byte("not json"),
		"payload not json":    mustJSON(t, SignedDeviceSharePolicy{Payload: []byte("x"), Signature: ed25519.Sign(priv, []byte("x"))}),
		"unknown payload key": mustJSON(t, SignedDeviceSharePolicy{Payload: unknownField, Signature: ed25519.Sign(priv, unknownField)}),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			require.NoError(t, os.WriteFile(path, data, 0600))
			_, err := LoadDeviceSharePolicyCache(path, pub, "tenant-a")
			require.ErrorIs(t, err, ErrDeviceSharePolicyCacheInvalid)
		})
	}
}

// An older signed policy, which may be looser, never replaces a newer one:
// the cache cannot be rolled back through the host's own save path.
func TestDeviceSharePolicyCache_NeverRollsBackToAnOlderPolicy(t *testing.T) {
	pub, priv := newBackendKey(t)
	path := DeviceSharePolicyCachePath(t.TempDir())
	now := time.Now()

	newer := backendStatement("tenant-a", now)
	older := backendStatement("tenant-a", now.Add(-time.Hour))
	older.Policy.AllowUnattestableDevices = true

	require.NoError(t, SaveDeviceSharePolicyCache(path, signStatement(t, newer, priv), pub, "tenant-a"))
	err := SaveDeviceSharePolicyCache(path, signStatement(t, older, priv), pub, "tenant-a")
	require.ErrorIs(t, err, ErrDeviceSharePolicyRollback)

	got, err := LoadDeviceSharePolicyCache(path, pub, "tenant-a")
	require.NoError(t, err)
	assert.False(t, got.Policy.AllowUnattestableDevices, "the newer policy stays cached")

	// A newer statement replaces it, and a cache that no longer verifies
	// (here: signed by a key the host no longer trusts) is replaced too.
	latest := backendStatement("tenant-a", now.Add(time.Hour))
	require.NoError(t, SaveDeviceSharePolicyCache(path, signStatement(t, latest, priv), pub, "tenant-a"))
	rotatedPub, rotatedPriv := newBackendKey(t)
	rotated := backendStatement("tenant-a", now.Add(-2*time.Hour))
	require.NoError(t, SaveDeviceSharePolicyCache(path, signStatement(t, rotated, rotatedPriv), rotatedPub, "tenant-a"))
	got, err = LoadDeviceSharePolicyCache(path, rotatedPub, "tenant-a")
	require.NoError(t, err)
	assert.True(t, rotated.IssuedAt.Equal(got.IssuedAt))
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return data
}
