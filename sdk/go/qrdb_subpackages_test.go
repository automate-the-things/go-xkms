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

package xkms

import (
	"context"
	"testing"

	qrdbcluster "github.com/jeremyhahn/go-qrdb/sdk/go/cluster"
	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
)

// TestNewObjectStorageMemory_IsQRDBStorageEngine checks the ObjectStorage
// re-export is the qrdb storage subpackage engine and round-trips a value.
func TestNewObjectStorageMemory_IsQRDBStorageEngine(t *testing.T) {
	store := NewObjectStorageMemory()
	var _ qrdbstorage.Storage = store

	if err := store.Set([]byte("k"), []byte("v")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := store.Get([]byte("k"))
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != "v" {
		t.Fatalf("Get = %q, want %q", got, "v")
	}
}

// TestQRDBNewStaticDiscovery_ReturnsConfiguredPeers checks the discovery
// re-exports resolve to the qrdb cluster subpackage.
func TestQRDBNewStaticDiscovery_ReturnsConfiguredPeers(t *testing.T) {
	cfg := QRDBDiscoveryStaticConfig{
		Peers: []QRDBPeer{{NodeID: 7, Address: "127.0.0.1:7000"}},
	}
	d := QRDBNewStaticDiscovery(cfg)
	defer func() { _ = d.Stop() }()
	direct := qrdbcluster.NewStaticDiscovery(cfg)
	defer func() { _ = direct.Stop() }()
	if d.Name() != direct.Name() {
		t.Fatalf("Name = %q, want the cluster subpackage's %q", d.Name(), direct.Name())
	}

	peers, err := d.Discover(context.Background())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(peers) != 1 || peers[0].NodeID != 7 || peers[0].Address != "127.0.0.1:7000" {
		t.Fatalf("Discover = %+v, want the one configured peer", peers)
	}
}
