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

//go:build raft

package nodebackup

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/server"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestInventory_ClusterCACache boots the first member of a two-member
// cluster. It issues its transport certificate out of "cluster-ca" before it
// opens the store. The other member has no identity here, so the boot itself
// is refused after that. Only a raft build can cluster.
func TestInventory_ClusterCACache(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	dataDir := t.TempDir()
	cfg := bootConfig(t, dataDir)
	self := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	cfg.Cluster = config.ClusterConfig{
		Enabled:        true,
		NodeID:         1,
		RaftAddress:    self,
		ListenAddress:  self,
		Peers:          fmt.Sprintf("1=%s,2=127.0.0.1:%d", self, freePort(t)),
		RaftEnrollment: config.RaftEnrollmentConfig{CAKeyProtection: "none", AdvertiseNoisePort: freePort(t)},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := server.StartHostNode(server.HostNodeConfig{Config: cfg, BootContext: ctx})
	require.Error(t, err)

	info, err := os.Lstat(filepath.Join(dataDir, "cluster-ca"))
	require.NoError(t, err)
	row, ok, err := lookup(fs.FileInfoToDirEntry(info))
	require.NoError(t, err)
	require.True(t, ok, "cluster-ca has an Inventory row")
	assert.Equal(t, Entry{Name: "cluster-ca", Class: Regenerated, Dir: true}, row)

	// The directory as a whole is refused: the clustered store beside the
	// cache is not one the standalone backup answers for.
	_, err = Collect(dataDir)
	var unknown *UnknownEntryError
	require.ErrorAs(t, err, &unknown)
}
