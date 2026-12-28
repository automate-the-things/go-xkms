//go:build integration && raft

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

package clusterdatabases

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// databases are the named databases the suite covers.
var databases = []string{appraisal.DatabaseName, truststore.DatabaseName, certstore.DatabaseName}

// TestNamedDatabases_EveryMemberReadsAndWrites writes a record in each
// database on each member and reads it on the other two.
func TestNamedDatabases_EveryMemberReadsAndWrites(t *testing.T) {
	members := newCluster(t)
	requireAllReadAndWrite(t, "all", members...)
}

// requireAllReadAndWrite has each of the running members write a record in
// each database and requires every one of them to read it.
func requireAllReadAndWrite(t *testing.T, round string, running ...*member) {
	t.Helper()
	for _, name := range databases {
		for _, writer := range running {
			key := fmt.Sprintf("suite/%s/from-%d", round, writer.id)
			value := fmt.Sprintf("%s of member %d in %s", round, writer.id, name)
			writer.write(t, name, key, value)
			for _, reader := range running {
				reader.requireRead(t, name, key, value)
			}
		}
	}
}

// write stores a record on this member. A cluster that has just lost a
// member may have no leader yet, so it tries until the budget ends.
func (m *member) write(t *testing.T, database, key, value string) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		kv, err := m.srv.Datastore().DatabaseKVStore(t.Context(), database)
		require.NoError(c, err)
		require.NoError(c, kv.Put(t.Context(), key, []byte(value)))
	}, settleBudget, 50*time.Millisecond, "member %d writes %s in %s", m.id, key, database)
}

// requireRead waits until this member reads the record.
func (m *member) requireRead(t *testing.T, database, key, value string) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		kv, err := m.srv.Datastore().DatabaseKVStore(t.Context(), database)
		require.NoError(c, err)
		got, err := kv.Get(t.Context(), key)
		require.NoError(c, err)
		require.Equal(c, value, string(got))
	}, settleBudget, 50*time.Millisecond, "member %d reads %s in %s", m.id, key, database)
}
