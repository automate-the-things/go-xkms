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

// Package nodebackup knows which files a go-xkms node keeps under
// datastore.path beside its go-qrdb store, and what a backup does with each.
package nodebackup

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
)

// class says what a node backup does with an entry.
type class int

const (
	// Carried entries are archived and restore onto any host.
	Carried class = iota + 1
	// HostBound entries are archived, but are sealed to the source host's
	// TPM: they are of use on that host only.
	HostBound
	// Regenerated entries are not archived: the node writes them again.
	Regenerated
)

// Entry is one go-xkms file or directory directly under the data directory.
type Entry struct {
	// Name is the entry's base name. In Inventory it is a filepath.Match
	// pattern; Collect returns the name found on disk.
	Name string
	// Class says what a backup does with the entry.
	Class class
	// Dir is true for a directory and false for a regular file.
	Dir bool
}

// Inventory is the one table of go-xkms entries under datastore.path that lie
// outside the go-qrdb store. A new file under datastore.path gets a row here;
// without one, Collect refuses the directory.
var Inventory = []Entry{
	{Name: "pin", Class: Carried, Dir: true},
	{Name: "admin-cert.pem", Class: Carried},
	{Name: "admin-key.pem", Class: Carried},
	{Name: "bootstrap-noise-x25519.key", Class: Carried},
	{Name: "bootstrap-noise-p256.key", Class: Carried},
	{Name: "offline-ca-requests", Class: Carried, Dir: true},
	{Name: "offline-ca-issued", Class: Carried, Dir: true},
	{Name: "audit-events.ndjson", Class: Carried},
	// Rotation archives: audit-events-<date>-<n>.ndjson.
	{Name: "audit-events-*.ndjson", Class: Carried},
	{Name: "acme", Class: Carried, Dir: true},
	// The root bundle the init ceremony writes.
	{Name: "ca-bundle.pem", Class: Carried},
	{Name: "spki-pin.txt", Class: Carried},
	// Cloud KMS key metadata: without it a cloud-sealed node cannot unseal.
	{Name: embeddednode.CloudNodeSealSubdir, Class: Carried, Dir: true},

	{Name: embeddednode.KeyDirSubdir, Class: HostBound, Dir: true},
	{Name: embeddednode.PresealSubdir, Class: HostBound, Dir: true},

	{Name: "cluster-ca", Class: Regenerated, Dir: true},
	{Name: "unified-tls", Class: Regenerated, Dir: true},
	// The audit trail's writer lock.
	{Name: "audit-events.ndjson.lock", Class: Regenerated},
}

// storeOwned names what the standalone go-qrdb node keeps in the same
// directory. go-qrdb's own backup answers for these.
var storeOwned = map[string]struct{}{
	".qrdb-node-store.lock":    {},
	".qrdb-run-mode":           {},
	".qrdb-run-mode.lock":      {},
	"databases":                {},
	"dropped":                  {},
	"feature-activations.json": {},
	"file":                     {},
	"objstore":                 {},
	"objstore-lsm":             {},
	"objstore-lsm-cache":       {},
	"pebble":                   {},
	"releasing":                {},
	"seal":                     {},
	"tenant-volumes":           {},
	"tenants":                  {},
	"vector":                   {},
}

// vtpmState names the virtual TPM's state and runtime directories.
var vtpmState = map[string]struct{}{
	"vtpm":     {},
	"vtpm-run": {},
}

// Collect returns the Inventory entries present in dataDir, in name order and
// with every class included. It answers *VTPMStateError for virtual TPM state
// and *UnknownEntryError for an entry that is neither in Inventory nor
// store-owned.
func Collect(dataDir string) ([]Entry, error) {
	found, err := os.ReadDir(dataDir)
	if err != nil {
		return nil, fmt.Errorf("nodebackup: read data directory: %w", err)
	}
	var entries []Entry
	for _, de := range found {
		name := de.Name()
		if _, ok := storeOwned[name]; ok {
			continue
		}
		path := filepath.Join(dataDir, name)
		if _, ok := vtpmState[name]; ok {
			return nil, &VTPMStateError{Path: path}
		}
		entry, ok, err := lookup(de)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &UnknownEntryError{Path: path, Mode: de.Type()}
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// lookup finds the Inventory row for de, by name and by kind.
func lookup(de os.DirEntry) (Entry, bool, error) {
	for _, row := range Inventory {
		match, err := filepath.Match(row.Name, de.Name())
		if err != nil {
			return Entry{}, false, fmt.Errorf("nodebackup: inventory pattern %q: %w", row.Name, err)
		}
		if match && (row.Dir && de.IsDir() || !row.Dir && de.Type().IsRegular()) {
			row.Name = de.Name()
			return row, true, nil
		}
	}
	return Entry{}, false, nil
}
