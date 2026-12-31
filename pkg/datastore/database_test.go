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
	"log/slog"
	"path/filepath"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// TestDatabaseKVStore_CreatesAndScopesDatabase proves the named database
// does not exist at Open, DatabaseKVStore creates it, and the returned
// KVStore's writes are confined to it -- invisible to the default database.
func TestDatabaseKVStore_CreatesAndScopesDatabase(t *testing.T) {
	ctx := t.Context()
	ds := openTestDatastore(t, memoryConfig(t))

	kv, err := ds.DatabaseKVStore(ctx, "oidc")
	require.NoError(t, err)
	require.NoError(t, kv.Put(ctx, "k", []byte("v")))
	got, err := kv.Get(ctx, "k")
	require.NoError(t, err)
	assert.Equal(t, []byte("v"), got)

	exists, err := ds.Client().KVStore().Exists(ctx, "k")
	require.NoError(t, err)
	assert.False(t, exists, "the default database must not see the named database's key")
}

// TestDatabaseKVStore_TransportWithoutDatabasePlane proves a client whose
// transport cannot scope to a database -- one serving KV alone -- is refused
// with *ErrDatabaseScope rather than reaching for the database plane it lacks.
func TestDatabaseKVStore_TransportWithoutDatabasePlane(t *testing.T) {
	client, _, err := testutil.NewQRDBFakeClient()
	require.NoError(t, err)
	ds, err := New(client, config.DatastoreConfig{})
	require.NoError(t, err)

	kv, err := ds.DatabaseKVStore(t.Context(), "oidc")
	assert.Nil(t, kv)
	var scopeErr *ErrDatabaseScope
	require.ErrorAs(t, err, &scopeErr)
	assert.Equal(t, "oidc", scopeErr.Name)
	var unsupported *qrdbtransport.DatabaseScopeUnsupportedError
	assert.ErrorAs(t, err, &unsupported)
}

// TestDatabaseKVStore_Idempotent proves a second call for the same name
// returns the same store rather than failing on "already exists".
func TestDatabaseKVStore_Idempotent(t *testing.T) {
	ctx := t.Context()
	ds := openTestDatastore(t, memoryConfig(t))

	first, err := ds.DatabaseKVStore(ctx, "oidc")
	require.NoError(t, err)
	second, err := ds.DatabaseKVStore(ctx, "oidc")
	require.NoError(t, err)
	assert.Same(t, first, second)
}

// TestDatabaseKVStore_DAOFactoryServesOpenedDatabase proves the factory
// serves a named database only once it is opened, and that a DAO built for
// it writes there and not to the default database.
func TestDatabaseKVStore_DAOFactoryServesOpenedDatabase(t *testing.T) {
	ctx := t.Context()
	ds := openTestDatastore(t, memoryConfig(t))

	_, err := dao.New(ds.DAOFactory(), "oidc", "notes", newNote)
	var unavailable *dao.DatabaseUnavailableError
	require.ErrorAs(t, err, &unavailable, "an unopened database must not fall back to the default one")

	_, err = ds.DatabaseKVStore(ctx, "oidc")
	require.NoError(t, err)
	id := saveNote(t, ds, "oidc", "notes", "scoped")
	assert.Equal(t, "scoped", loadNote(t, ds, "oidc", "notes", id))

	unscoped, err := dao.New(ds.DAOFactory(), "", "notes", newNote)
	require.NoError(t, err)
	count, err := unscoped.Count(ctx)
	require.NoError(t, err)
	assert.Zero(t, count)
}

// TestDatabaseKVStore_BackendOverrideHonoured proves a Datastore.Databases
// entry's Backend is the one go-qrdb creates the database with, and that a
// database with no entry falls back to Datastore.Engine.
func TestDatabaseKVStore_BackendOverrideHonoured(t *testing.T) {
	ctx := t.Context()
	cfg := memoryConfig(t)
	cfg.Datastore.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "oidc", Backend: "file"}}
	ds := openTestDatastore(t, cfg)

	for name, want := range map[string]string{"oidc": "file", "audit": "memory"} {
		_, err := ds.DatabaseKVStore(ctx, name)
		require.NoError(t, err)
		info, err := ds.Client().Database().GetDatabase(ctx, name)
		require.NoError(t, err)
		assert.Equal(t, want, info.Backend, name)
	}
}

// TestDatabaseKVStore_Refusals proves an empty name and a database go-qrdb
// cannot create both fail with typed errors, and neither is served after.
func TestDatabaseKVStore_Refusals(t *testing.T) {
	ctx := t.Context()
	cfg := memoryConfig(t)
	cfg.Datastore.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "bad", Backend: "carrier-pigeon"}}
	ds := openTestDatastore(t, cfg)

	kv, err := ds.DatabaseKVStore(ctx, "")
	assert.Nil(t, kv)
	assert.ErrorIs(t, err, ErrDatabaseNameRequired)

	kv, err = ds.DatabaseKVStore(ctx, "bad")
	assert.Nil(t, kv)
	var ensureErr *ErrEnsureDatabase
	require.ErrorAs(t, err, &ensureErr)
	assert.Equal(t, "bad", ensureErr.Name)
	assert.Nil(t, ds.databaseStore("bad", 0))
}

// TestResolveDatabaseBackend pins the override/default resolution table.
func TestResolveDatabaseBackend(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.DatastoreConfig
		want string
	}{
		{
			name: "override honoured",
			cfg: config.DatastoreConfig{
				Engine:    "pebble",
				Databases: []qrdbsdk.DaemonDatabaseConfig{{Name: "oidc", Backend: "File"}},
			},
			want: "file",
		},
		{
			name: "no matching override falls back to engine",
			cfg: config.DatastoreConfig{
				Engine:    "memory",
				Databases: []qrdbsdk.DaemonDatabaseConfig{{Name: "other", Backend: "file"}},
			},
			want: "memory",
		},
		{
			name: "empty override falls back to engine",
			cfg: config.DatastoreConfig{
				Engine:    "pebble",
				Databases: []qrdbsdk.DaemonDatabaseConfig{{Name: "oidc"}},
			},
			want: "pebble",
		},
		{
			name: "empty engine defaults to pebble",
			want: "pebble",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, resolveDatabaseBackend(tc.cfg, false, "oidc"))
		})
	}
}

// TestResolveDatabaseBackend_ClusteredIsRaft proves a clustered node places
// every named database on Raft, whatever the engine and the entries say.
func TestResolveDatabaseBackend_ClusteredIsRaft(t *testing.T) {
	for _, engine := range []string{"", "memory", "file", "pebble"} {
		cfg := config.DatastoreConfig{
			Engine:    engine,
			Databases: []qrdbsdk.DaemonDatabaseConfig{{Name: "oidc", Backend: "file"}, {Name: "ssh"}},
		}
		for _, name := range []string{"oidc", "ssh", "ca"} {
			assert.Equal(t, "raft", resolveDatabaseBackend(cfg, true, name), "engine %q, database %q", engine, name)
		}
	}
}

// TestResolveDatabaseBackend_StandaloneKeepsTheEngine proves a node that is
// not clustered keeps datastore.engine for every database without an entry.
func TestResolveDatabaseBackend_StandaloneKeepsTheEngine(t *testing.T) {
	for _, engine := range []string{"memory", "file", "pebble"} {
		assert.Equal(t, engine, resolveDatabaseBackend(config.DatastoreConfig{Engine: engine}, false, "ca"))
	}
}

// openClustered returns a datastore under the clustered rule over the client
// of ds, a node that is not a member itself.
func openClustered(t *testing.T, ds *Datastore) *Datastore {
	t.Helper()
	clustered, err := New(ds.Client(), config.DatastoreConfig{Engine: "memory"},
		WithCallContext(ds.bind), WithClustered(true))
	require.NoError(t, err)
	return clustered
}

// TestEnsureDatabase_ClusteredRefusesALocalRecord proves a clustered node
// refuses, by name, a database recorded on a local backend, and serves
// nothing for it. The same record is accepted when the node is not clustered.
func TestEnsureDatabase_ClusteredRefusesALocalRecord(t *testing.T) {
	ctx := t.Context()
	local := openTestDatastore(t, memoryConfig(t))
	_, err := local.DatabaseKVStore(ctx, "trust_roots")
	require.NoError(t, err)

	clustered := openClustered(t, local)
	kv, err := clustered.DatabaseKVStore(ctx, "trust_roots")
	assert.Nil(t, kv)
	var refused *ErrDatabaseNotClustered
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, "trust_roots", refused.Name)
	assert.Equal(t, "memory", refused.Backend)
	assert.ErrorContains(t, err, `"trust_roots"`)
	assert.Nil(t, clustered.databaseStore("trust_roots", 0))
}

// TestEnsureDatabase_ClusteredCreatesOnRaft proves a database created under
// the clustered rule is recorded on Raft and not on the node's engine, and
// that a second datastore opens the recorded one.
func TestEnsureDatabase_ClusteredCreatesOnRaft(t *testing.T) {
	ctx := t.Context()
	local := openTestDatastore(t, memoryConfig(t))

	_, err := openClustered(t, local).DatabaseKVStore(ctx, "ca")
	require.NoError(t, err)
	callCtx, err := local.callContext(ctx)
	require.NoError(t, err)
	info, err := local.Client().Database().GetDatabase(callCtx, "ca")
	require.NoError(t, err)
	assert.Equal(t, "raft", info.Backend)

	_, err = openClustered(t, local).DatabaseKVStore(ctx, "ca")
	assert.NoError(t, err)
}

// TestCreateDatabase_ClusteredRefusesALocalBackend proves a create on a local
// backend is refused under the clustered rule with a typed error that does not
// call the database recorded, and leaves no record. A node that is not
// clustered creates the same database.
func TestCreateDatabase_ClusteredRefusesALocalBackend(t *testing.T) {
	local := openTestDatastore(t, memoryConfig(t))
	ctx, err := local.callContext(t.Context())
	require.NoError(t, err)

	for _, backend := range []string{"memory", "file", "pebble", ""} {
		err = createDatabase(ctx, local.Client(), true, "one-member", backend)
		var refused *ErrDatabaseNotClustered
		require.ErrorAs(t, err, &refused, "backend %q", backend)
		assert.Equal(t, "one-member", refused.Name)
		assert.Equal(t, backend, refused.Backend)
		assert.NotContains(t, err.Error(), "is recorded")
		_, err = local.Client().Database().GetDatabase(ctx, "one-member")
		assert.Error(t, err, "backend %q left a record", backend)
	}

	require.NoError(t, createDatabase(ctx, local.Client(), false, "one-member", "memory"))
	info, err := local.Client().Database().GetDatabase(ctx, "one-member")
	require.NoError(t, err)
	assert.Equal(t, "memory", info.Backend)
}

// TestOpen_RefusesClustering proves Open, which never builds a clustered node,
// refuses a configuration with clustering on in either mode, names the entry
// point that builds one, and leaves nothing behind.
func TestOpen_RefusesClustering(t *testing.T) {
	for _, mode := range []string{"", "standalone", "remote"} {
		t.Run("mode "+mode, func(t *testing.T) {
			cfg := memoryConfig(t)
			cfg.Datastore.Mode = mode
			cfg.Datastore.Path = filepath.Join(t.TempDir(), "datastore")
			cfg.Cluster.Enabled = true

			ds, err := Open(t.Context(), cfg, slog.New(slog.DiscardHandler))
			if ds != nil {
				require.NoError(t, ds.Close())
			}
			require.ErrorIs(t, err, errOpenClustered)
			assert.ErrorContains(t, err, "embeddednode.NewNode")
			assert.NoDirExists(t, cfg.Datastore.Path)
		})
	}
}

// racedDatabases is a database plane on which another member creates the
// database between the first read and the create: the first GetDatabase finds
// nothing and CreateDatabase finds it there.
type racedDatabases struct {
	qrdbtransport.DatabaseClient

	record  *qrdbtransport.DatabaseInfo
	readErr error
	reads   int
}

func (r *racedDatabases) GetDatabase(context.Context, string) (*qrdbtransport.DatabaseInfo, error) {
	r.reads++
	if r.reads == 1 {
		return nil, errors.New("not found")
	}
	return r.record, r.readErr
}

func (r *racedDatabases) CreateDatabase(context.Context, qrdbtransport.CreateDatabaseRequest) (*qrdbtransport.DatabaseInfo, error) {
	return nil, &qrdbsdk.DBAlreadyExistsError{}
}

// racedTransport is the fake transport with a racedDatabases plane.
type racedTransport struct {
	*testutil.QRDBFakeTransport
	*racedDatabases
}

// TestEnsureDatabase_CreateRace proves the record of a lost create race is
// held to the clustered rule, and that one that cannot be read is refused.
func TestEnsureDatabase_CreateRace(t *testing.T) {
	unreadable := errors.New("no leader")
	ensure := func(t *testing.T, clustered bool, databases *racedDatabases) error {
		t.Helper()
		client, err := qrdbsdk.NewClient(&racedTransport{QRDBFakeTransport: testutil.NewQRDBFakeTransport(), racedDatabases: databases})
		require.NoError(t, err)
		return ensureDatabase(t.Context(), client, config.DatastoreConfig{}, clustered, "ca")
	}

	assert.NoError(t, ensure(t, true, &racedDatabases{record: &qrdbtransport.DatabaseInfo{Backend: "raft"}}))
	assert.NoError(t, ensure(t, false, &racedDatabases{record: &qrdbtransport.DatabaseInfo{Backend: "pebble"}}))

	var refused *ErrDatabaseNotClustered
	require.ErrorAs(t, ensure(t, true, &racedDatabases{record: &qrdbtransport.DatabaseInfo{Backend: "pebble"}}), &refused)
	assert.Equal(t, "ca", refused.Name)
	require.ErrorAs(t, ensure(t, true, &racedDatabases{record: &qrdbtransport.DatabaseInfo{}}), &refused)
	assert.Empty(t, refused.Backend)

	err := ensure(t, true, &racedDatabases{readErr: unreadable})
	var ensureErr *ErrEnsureDatabase
	require.ErrorAs(t, err, &ensureErr)
	assert.ErrorIs(t, err, unreadable)
}
