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

//go:build tpm_simulator

package nodebackup

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/preseal"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
)

// tpmSealConfig is a node in dataDir whose barrier strategy is sealed by the
// TPM simulator.
func tpmSealConfig(dataDir string, strategy seal.StrategyID) *config.Config {
	return &config.Config{
		Datastore: config.DatastoreConfig{Path: dataDir},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: string(strategy)},
		Backends:  config.BackendsConfig{TPM2: &config.TPM2Config{UseSimulator: true}},
	}
}

// TestInventory_TPMNodeSeal resolves the tpm2 node seal, which keeps its key
// under the data directory.
func TestInventory_TPMNodeSeal(t *testing.T) {
	dataDir := t.TempDir()
	resolved, err := embeddednode.ResolveNodeSeal(tpmSealConfig(dataDir, seal.StrategyTPM2), slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.NoError(t, resolved.Close())

	entries, err := Collect(dataDir)
	require.NoError(t, err)
	assert.Equal(t, []Entry{{Name: "tpm2-keys", Class: HostBound, Dir: true}}, entries)
}

// TestInventory_PresealStore seals a PKCS#11 token PIN into the pre-barrier
// store, as `xkmsd seal-pkcs11-pin` does.
func TestInventory_PresealStore(t *testing.T) {
	dataDir := t.TempDir()
	store, closeStore, err := embeddednode.OpenPreseal(tpmSealConfig(dataDir, seal.StrategyPKCS11), slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	putErr := store.Put(context.Background(), preseal.PKCS11PIN, []byte("1234"))
	require.NoError(t, closeStore())
	require.NoError(t, putErr)

	entries, err := Collect(dataDir)
	require.NoError(t, err)
	assert.Contains(t, entries, Entry{Name: "preseal", Class: HostBound, Dir: true})
}
