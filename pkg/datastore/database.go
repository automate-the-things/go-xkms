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

package datastore

import (
	"context"
	"errors"
	"strings"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// clusteredBackend is the backend every named database of a clustered node
// is on: the one go-qrdb backend whose records every member holds.
const clusteredBackend = string(qrdbsdk.BackendRaft)

// ensureDatabase confirms the named database exists, creating it with its
// resolved backend when it does not. A CreateDatabase race -- another
// composition root ensuring the same database concurrently -- resolves to
// success rather than an error: the database existing is the postcondition
// ensureDatabase promises, regardless of who created it.
//
// On a clustered node the database must also be recorded on Raft. One
// recorded on any other backend is served by the member that created it
// alone, so it is refused with *ErrDatabaseNotClustered; the winner of a
// create race is read back and held to the same rule.
func ensureDatabase(ctx context.Context, client *qrdbsdk.Client, cfg config.DatastoreConfig, clustered bool, name string) error {
	if info, err := client.Database().GetDatabase(ctx, name); err == nil {
		return checkRecordedBackend(clustered, name, info)
	}

	err := createDatabase(ctx, client, clustered, name, resolveDatabaseBackend(cfg, clustered, name))
	if err == nil {
		return nil
	}

	var exists *qrdbsdk.DBAlreadyExistsError
	if !errors.As(err, &exists) {
		return &ErrEnsureDatabase{Name: name, Err: err}
	}
	if !clustered {
		return nil
	}
	info, err := client.Database().GetDatabase(ctx, name)
	if err != nil {
		return &ErrEnsureDatabase{Name: name, Err: err}
	}
	return checkRecordedBackend(clustered, name, info)
}

// createDatabase creates the named database on backend. Every create of this
// package goes through it: on a clustered node it refuses a backend other than
// Raft with *ErrDatabaseNotClustered before go-qrdb is called, so nothing is
// recorded that would refuse the member's next start. The node's role cannot
// refuse it instead: go-qrdb asks databases:create of a create on Raft too.
func createDatabase(ctx context.Context, client *qrdbsdk.Client, clustered bool, name, backend string) error {
	if clustered && backend != clusteredBackend {
		return &ErrDatabaseNotClustered{Name: name, Backend: backend, unrecorded: true}
	}
	_, err := client.Database().CreateDatabase(ctx, qrdbtransport.CreateDatabaseRequest{
		Name:    name,
		Backend: backend,
	})
	return err
}

// checkRecordedBackend refuses, on a clustered node, a database recorded on
// a backend other than Raft. A record that names no backend is refused too.
func checkRecordedBackend(clustered bool, name string, info *qrdbtransport.DatabaseInfo) error {
	if !clustered {
		return nil
	}
	var backend string
	if info != nil {
		backend = info.Backend
	}
	if backend != clusteredBackend {
		return &ErrDatabaseNotClustered{Name: name, Backend: backend}
	}
	return nil
}

// resolveDatabaseBackend returns the go-qrdb storage backend the named
// database is created with. A clustered node places every one on Raft, so
// each member serves it: cfg.Engine is the engine of a node that is not
// clustered, and config.Validate refuses a cfg.Databases entry that names
// another backend. A node that is not clustered uses the cfg.Databases
// override for name when one is configured with a non-empty Backend, and
// cfg.Engine (already defaulted to "pebble" by config.Validate) otherwise.
func resolveDatabaseBackend(cfg config.DatastoreConfig, clustered bool, name string) string {
	if clustered {
		return clusteredBackend
	}
	for _, db := range cfg.Databases {
		if db.Name == name && db.Backend != "" {
			return strings.ToLower(strings.TrimSpace(db.Backend))
		}
	}
	engine := strings.ToLower(strings.TrimSpace(cfg.Engine))
	if engine == "" {
		engine = "pebble"
	}
	return engine
}
