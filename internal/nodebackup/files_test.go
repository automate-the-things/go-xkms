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

package nodebackup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/server"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/firstbootca"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// bootConfig configures a standalone node on dataDir. Everything the test
// itself needs (socket, software keys, JWT key) lies outside dataDir.
func bootConfig(t *testing.T, dataDir string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	jwtKey := filepath.Join(dir, "jwt.pem")
	require.NoError(t, os.WriteFile(jwtKey, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))

	return &config.Config{
		Server:    config.ServerConfig{Host: "127.0.0.1"},
		Protocols: config.ProtocolsConfig{Unix: true},
		Unix:      config.UnixConfig{SocketPath: filepath.Join(dir, "xkms.sock")},
		Logging:   config.LoggingConfig{Level: "error", Format: "json"},
		TLS: config.TLSConfig{
			Enabled:              true,
			ServerCN:             "localhost",
			IncludeLocalhostSANs: true,
			ClientAuth:           "verify",
		},
		Auth: config.AuthConfig{
			Enabled: true,
			Type:    "jwt",
			JWT: &config.JWTConfig{
				PublicKeyFile: jwtKey,
				Issuer:        "test-issuer",
				Audience:      []string{"test-audience"},
			},
		},
		Datastore: config.DatastoreConfig{Path: dataDir},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: "none"},
		CA:        firstbootca.Config("nodebackup-test"),
		Default:   config.DefaultConfig("software"),
		Backends: config.BackendsConfig{
			Software: &config.SoftwareConfig{Enabled: true, Path: filepath.Join(dir, "software")},
		},
	}
}

// TestInventory_CoversEveryEntryOfABootedNode opens a standalone node, then
// boots a first-boot server on the same data directory, and requires every
// entry left on disk to be store-owned or in Inventory: after the bare node
// stops, while the server runs and after it stops.
func TestInventory_CoversEveryEntryOfABootedNode(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	dataDir := t.TempDir()
	cfg := bootConfig(t, dataDir)
	node, _, err := embeddednode.OpenEmbeddedNode(context.Background(), embeddednode.EmbeddedNodeOptions{
		Config: cfg,
		Logger: slog.New(slog.DiscardHandler),
	})
	require.NoError(t, err)
	require.NoError(t, node.Close())
	bare, err := Collect(dataDir)
	require.NoError(t, err)
	assert.Empty(t, bare, "a bare node writes store-owned entries only")

	hn, err := server.StartHostNode(server.HostNodeConfig{Config: cfg})
	require.NoError(t, err)
	stopped := false
	defer func() {
		if !stopped {
			assert.NoError(t, hn.Server.Shutdown())
		}
	}()
	running, err := Collect(dataDir)
	require.NoError(t, err)
	assert.Contains(t, running, Entry{Name: "admin-cert.pem", Class: Carried})
	assert.Contains(t, running, Entry{Name: "admin-key.pem", Class: Carried})

	stopped = true
	require.NoError(t, hn.Server.Shutdown())
	after, err := Collect(dataDir)
	require.NoError(t, err)
	assert.Subset(t, after, running)
}

func TestCollect_ReturnsPresentEntriesWithTheirClass(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"pin", "tpm2-keys", "unified-tls", "pebble"} {
		require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0o700))
	}
	for _, name := range []string{"audit-events.ndjson", "audit-events-2026-12-23-000.ndjson"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0o600))
	}

	got, err := Collect(dir)
	require.NoError(t, err)
	assert.Equal(t, []Entry{
		{Name: "audit-events-2026-12-23-000.ndjson", Class: Carried},
		{Name: "audit-events.ndjson", Class: Carried},
		{Name: "pin", Class: Carried, Dir: true},
		{Name: "tpm2-keys", Class: HostBound, Dir: true},
		{Name: "unified-tls", Class: Regenerated, Dir: true},
	}, got)
}

func TestCollect_UnknownEntryIsRefused(t *testing.T) {
	t.Run("name not in the table", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dir, "pin"), 0o700))
		path := filepath.Join(dir, "new-state.json")
		require.NoError(t, os.WriteFile(path, nil, 0o600))

		got, err := Collect(dir)
		var unknown *UnknownEntryError
		require.ErrorAs(t, err, &unknown)
		assert.Equal(t, path, unknown.Path)
		assert.ErrorContains(t, err, "new-state.json")
		assert.Nil(t, got)
	})
	t.Run("table name on a symlink", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "pin")
		require.NoError(t, os.Symlink(t.TempDir(), path))

		_, err := Collect(dir)
		var unknown *UnknownEntryError
		require.ErrorAs(t, err, &unknown)
		assert.Equal(t, path, unknown.Path)
		assert.Equal(t, os.ModeSymlink, unknown.Mode)
	})
	t.Run("missing data directory", func(t *testing.T) {
		_, err := Collect(filepath.Join(t.TempDir(), "absent"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func TestCollect_VTPMStateIsRefused(t *testing.T) {
	for _, name := range []string{"vtpm", "vtpm-run"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			require.NoError(t, os.Mkdir(path, 0o700))

			got, err := Collect(dir)
			var vtpm *VTPMStateError
			require.ErrorAs(t, err, &vtpm)
			assert.Equal(t, path, vtpm.Path)
			assert.ErrorContains(t, err, name)
			assert.Nil(t, got)
		})
	}
}
