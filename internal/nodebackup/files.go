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
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
)

// Class says what a node backup does with an entry.
type Class int

const (
	// Carried entries are archived and restore onto any host.
	Carried Class = iota + 1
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
	Class Class
	// Dir is true for a directory and false for a regular file.
	Dir bool
}

// Inventory is the one table of go-xkms entries under datastore.path that lie
// outside the go-qrdb store. A new file under datastore.path gets a row here;
// without one, Collect refuses the directory.
var Inventory = []Entry{
	// The packaging creates these two for the operator: keys is the software
	// backend's path in the packaged configuration, certs holds certificates
	// placed there by hand.
	{Name: "keys", Class: Carried, Dir: true},
	{Name: "certs", Class: Carried, Dir: true},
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
	// The key-use trail of xkmsctl's embedded mode on the packaged key
	// directory: it lies beside that directory, named after it.
	{Name: "keys.key-use-audit", Class: Carried, Dir: true},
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
// directory, true for a directory and false for a regular file. go-qrdb's own
// backup answers for these.
var storeOwned = map[string]bool{
	".qrdb-node-store.lock":    false,
	".qrdb-run-mode":           false,
	".qrdb-run-mode.lock":      false,
	"databases":                true,
	"dropped":                  true,
	"feature-activations.json": false,
	"file":                     true,
	"objstore":                 true,
	"objstore-lsm":             true,
	"objstore-lsm-cache":       true,
	"objstore-lsm-cache.lock":  false,
	"pebble":                   true,
	"releasing":                true,
	"seal":                     true,
	"tenant-volumes":           true,
	"tenants":                  true,
	"vector":                   true,
}

// vtpmState names the virtual TPM's state and runtime directories.
var vtpmState = map[string]struct{}{
	"vtpm":     {},
	"vtpm-run": {},
}

// Collect returns the Inventory entries present in dataDir, in name order and
// with every class included. It answers *VTPMStateError for virtual TPM state,
// *InterruptedWriteError for the temporary file of an atomic write that never
// finished, and *UnknownEntryError for an entry that is neither in Inventory
// nor store-owned, or is not of the kind listed there. It follows no symlink.
func Collect(dataDir string) ([]Entry, error) {
	found, err := os.ReadDir(dataDir)
	if err != nil {
		return nil, fmt.Errorf("nodebackup: read data directory: %w", err)
	}
	var entries []Entry
	for _, de := range found {
		name := de.Name()
		if dir, ok := storeOwned[name]; ok && isKind(de, dir) {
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
			interrupted, err := interruptedWrite(de)
			if err != nil {
				return nil, err
			}
			if interrupted {
				return nil, &InterruptedWriteError{Path: path}
			}
			return nil, &UnknownEntryError{Path: path, Mode: de.Type()}
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// lookup finds the Inventory row for de, by name and by kind.
func lookup(de os.DirEntry) (Entry, bool, error) {
	return lookupName(de.Name(), func(row Entry) bool { return isKind(de, row.Dir) })
}

// isKind reports whether de is a directory (dir) or a regular file (!dir).
func isKind(de os.DirEntry, dir bool) bool {
	if dir {
		return de.IsDir()
	}
	return de.Type().IsRegular()
}

// interruptedWrite reports whether de is the temporary file that
// fsutil.WriteFileAtomic, stopped before its rename, leaves beside a file
// Inventory or storeOwned names: ".<name>.<digits>.tmp".
func interruptedWrite(de os.DirEntry) (bool, error) {
	rest, dotted := strings.CutPrefix(de.Name(), ".")
	rest, tmp := strings.CutSuffix(rest, ".tmp")
	i := strings.LastIndexByte(rest, '.')
	if !dotted || !tmp || i < 0 || !de.Type().IsRegular() {
		return false, nil
	}
	name, random := rest[:i], rest[i+1:]
	if random == "" || strings.Trim(random, "0123456789") != "" {
		return false, nil
	}
	if dir, ok := storeOwned[name]; ok {
		return !dir, nil
	}
	_, ok, err := lookupName(name, func(row Entry) bool { return !row.Dir })
	return ok, err
}

// lookupName finds the Inventory row that matches name and that accept takes.
func lookupName(name string, accept func(Entry) bool) (Entry, bool, error) {
	for _, row := range Inventory {
		match, err := filepath.Match(row.Name, name)
		if err != nil {
			return Entry{}, false, fmt.Errorf("nodebackup: inventory pattern %q: %w", row.Name, err)
		}
		if match && accept(row) {
			row.Name = name
			return row, true, nil
		}
	}
	return Entry{}, false, nil
}
