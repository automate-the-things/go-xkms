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
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

// databases are the named databases the suite covers.
var databases = []string{appraisal.DatabaseName, truststore.DatabaseName, certstore.DatabaseName}

// TestNamedDatabases_EveryMemberReadsAndWrites writes a record in each
// database on each member and reads it on the other two.
func TestNamedDatabases_EveryMemberReadsAndWrites(t *testing.T) {
	members := newCluster(t)
	requireAllReadAndWrite(t, "all", members)
}

// TestNamedDatabases_AfterTheCreatingMemberStops stops the member whose start
// created the databases; the other two read what it wrote, and still read and
// write.
func TestNamedDatabases_AfterTheCreatingMemberStops(t *testing.T) {
	members := newMembers(t)
	creator, others := members[0], members[1:]
	requireDatabases(t, others[0].standIn, false)
	startMember(t, creator)
	requireDatabases(t, others[0].standIn, true)
	for _, m := range others {
		startMember(t, m)
	}
	writeRound(t, "before", members)

	creator.stop(t)
	requireRound(t, "before", members, others)
	requireAllReadAndWrite(t, "after", others)
}

// TestNamedDatabases_AMemberThatRejoinsReadsWhatItMissed writes on two
// members while the third is stopped and reads it on the third once it is
// back.
func TestNamedDatabases_AMemberThatRejoinsReadsWhatItMissed(t *testing.T) {
	members := newCluster(t)
	running, away := members[:2], members[2]
	writeRound(t, "joined", members)

	away.stop(t)
	writeRound(t, "missed", running)

	startMember(t, away)
	requireRound(t, "joined", members, []*member{away})
	requireRound(t, "missed", running, []*member{away})
	requireAllReadAndWrite(t, "rejoined", members)
}

// TestNamedDatabases_ASecondMemberStartsWithItsCA starts a member after
// another has set up the CA. The second one has the same CA, issues with it,
// and the first reads the certificate it issued.
func TestNamedDatabases_ASecondMemberStartsWithItsCA(t *testing.T) {
	members := newMembers(t)
	first, second := members[0], members[1]
	startMember(t, first)
	root, err := first.srv.CA().CertificatePEM(t.Context(), rootCommonName)
	require.NoError(t, err)

	startMember(t, second)
	got, err := second.srv.CA().CertificatePEM(t.Context(), rootCommonName)
	require.NoError(t, err)
	require.Equal(t, string(root), string(got), "the second member has another root")

	const leafName = "issued-by-the-second-member"
	issued, err := second.srv.CA().IssueCertificate(t.Context(), &ca.CertificateRequest{
		Subject:  ca.Subject{CommonName: leafName},
		SANS:     &ca.SubjectAlternativeNames{DNS: []string{leafName}},
		Valid:    1,
		TenantID: scope.TenantName(""),
	})
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(root))
	_, err = issued.Certificate.Verify(x509.VerifyOptions{Roots: roots, DNSName: leafName})
	require.NoError(t, err)

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		leaf, err := first.srv.CA().CertificatePEM(t.Context(), leafName)
		require.NoError(c, err)
		block, _ := pem.Decode(leaf)
		require.NotNil(c, block)
		require.Equal(c, issued.Certificate.Raw, block.Bytes)
	}, settleBudget, 50*time.Millisecond, "the first member reads the certificate the second issued")
}

// requireDatabases requires that the cluster the node belongs to has all of
// the named databases, or none. A node refuses the question until it has
// confirmed the cluster's seal state, so it asks until the budget ends.
func requireDatabases(t *testing.T, node *qrdbnode.Node, exist bool) {
	t.Helper()
	ctx, err := node.ServiceContext(t.Context())
	require.NoError(t, err)
	for _, name := range databases {
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			_, err := node.Client().Database().GetDatabase(ctx, name)
			if exist {
				require.NoError(c, err)
				return
			}
			var notFound *qrdbsdk.DBNotFoundError
			require.ErrorAs(c, err, &notFound)
		}, settleBudget, 50*time.Millisecond, "database %s, expected to exist: %t", name, exist)
	}
}

// requireAllReadAndWrite has each of the running members write a record in
// each database and requires every one of them to read it.
func requireAllReadAndWrite(t *testing.T, round string, running []*member) {
	t.Helper()
	writeRound(t, round, running)
	requireRound(t, round, running, running)
}

// writeRound has each writer store one record of the round in each database.
func writeRound(t *testing.T, round string, writers []*member) {
	t.Helper()
	for _, name := range databases {
		for _, writer := range writers {
			key, value := roundRecord(round, name, writer)
			writer.write(t, name, key, value)
		}
	}
}

// requireRound requires each reader to read every record writeRound stored.
func requireRound(t *testing.T, round string, writers, readers []*member) {
	t.Helper()
	for _, name := range databases {
		for _, writer := range writers {
			key, value := roundRecord(round, name, writer)
			for _, reader := range readers {
				reader.requireRead(t, name, key, value)
			}
		}
	}
}

// roundRecord is the record the writer stores in the database in the round.
func roundRecord(round, database string, writer *member) (key, value string) {
	return fmt.Sprintf("suite/%s/from-%d", round, writer.id),
		fmt.Sprintf("%s of member %d in %s", round, writer.id, database)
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
