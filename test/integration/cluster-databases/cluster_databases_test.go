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
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

// databases are the named databases the suite covers.
var databases = []string{appraisal.DatabaseName, truststore.DatabaseName, certstore.DatabaseName}

// TestNamedDatabases takes one cluster through the starts and stops of its
// members. A cluster takes far longer to start than any of the steps, so they
// share one and run in order: each needs what the one before left.
func TestNamedDatabases(t *testing.T) {
	raftCA, jwtKey := newClusterCA(t, t.TempDir()), writeJWTPublicKey(t)
	members := newMembers(t, raftCA, jwtKey)
	creator, second, third := members[0], members[1], members[2]

	// The first start creates the databases and the CA.
	requireDatabases(t, second.standIn, false)
	startMember(t, creator)
	requireDatabases(t, second.standIn, true)
	root := creator.root(t)

	// Every one of the three members reads and writes.
	startMember(t, second)
	startMember(t, third)
	requireAllReadAndWrite(t, "all", members)

	// A member that rejoins reads what it missed.
	running, away := []*member{creator, second}, third
	writeRound(t, "joined", members)
	away.stop(t)
	writeRound(t, "missed", running)
	startMember(t, away)
	requireRound(t, "joined", members, []*member{away})
	requireRound(t, "missed", running, []*member{away})
	requireAllReadAndWrite(t, "rejoined", members)

	// The other two go on without the member whose start created the databases.
	others := []*member{second, third}
	writeRound(t, "before", members)
	creator.stop(t)
	requireRound(t, "before", members, others)
	requireAllReadAndWrite(t, "after", others)

	// A member the cluster did not have until then joins it, while the creator
	// is away, and reads what the three wrote before it came.
	late := admitMember(t, creator, members, raftCA, jwtKey)
	startMember(t, late)
	for _, m := range others {
		if m.srv == nil {
			startMember(t, m)
		}
	}
	requireRound(t, "before", members, []*member{late})
	joined := []*member{second, third, late}
	writeRound(t, "admitted", joined)

	// The creator is back, reads what it missed and has one CA with the late
	// member.
	startMember(t, creator)
	requireRound(t, "admitted", joined, []*member{creator})
	requireSameCA(t, root, creator, late)
	four := append(slices.Clone(members), late)
	requireAllReadAndWrite(t, "four", four)

	// The late member is one of those that go on without the creator.
	writeRound(t, "four before", four)
	creator.stop(t)
	requireRound(t, "four before", four, joined)
	requireAllReadAndWrite(t, "four after", joined)
}

// root returns the root certificate of the member's CA.
func (m *member) root(t *testing.T) []byte {
	t.Helper()
	root, err := m.srv.CA().CertificatePEM(t.Context(), rootCommonName)
	require.NoError(t, err)
	return root
}

// requireSameCA requires second to have root, the root first had before
// second was a member. second issues with it, and first reads the certificate.
func requireSameCA(t *testing.T, root []byte, first, second *member) {
	t.Helper()
	require.Equal(t, string(root), string(second.root(t)), "the second member has another root")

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

	pollMember(t, settleBudget, func(ctx context.Context) error {
		leaf, err := first.srv.CA().CertificatePEM(ctx, leafName)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(leaf)
		if block == nil || !bytes.Equal(issued.Certificate.Raw, block.Bytes) {
			return fmt.Errorf("it has another certificate: %q", leaf)
		}
		return nil
	}, "member %d reads the certificate %s that member %d issued", first.id, leafName, second.id)
}

// requireDatabases requires that the cluster the node belongs to has all of
// the named databases, or none. A node refuses the question until it has
// confirmed the cluster's seal state, so it asks until the budget ends.
func requireDatabases(t *testing.T, node *qrdbnode.Node, exist bool) {
	t.Helper()
	for _, name := range databases {
		pollMember(t, settleBudget, func(ctx context.Context) error {
			ctx, err := node.ServiceContext(ctx)
			if err != nil {
				return err
			}
			_, err = node.Client().Database().GetDatabase(ctx, name)
			if exist {
				return err
			}
			var notFound *qrdbsdk.DBNotFoundError
			if errors.As(err, &notFound) {
				return nil
			}
			return errors.Join(errors.New("the cluster does not answer that it has none"), err)
		}, "database %s, expected to exist: %t", name, exist)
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
	pollMember(t, settleBudget, func(ctx context.Context) error {
		kv, err := m.srv.Datastore().DatabaseKVStore(ctx, database)
		if err != nil {
			return err
		}
		return kv.Put(ctx, key, []byte(value))
	}, "member %d writes %s in %s", m.id, key, database)
}

// requireRead waits until this member reads the record.
func (m *member) requireRead(t *testing.T, database, key, value string) {
	t.Helper()
	pollMember(t, settleBudget, func(ctx context.Context) error {
		kv, err := m.srv.Datastore().DatabaseKVStore(ctx, database)
		if err != nil {
			return err
		}
		got, err := kv.Get(ctx, key)
		if err != nil {
			return err
		}
		if string(got) != value {
			return fmt.Errorf("the record is %q, not %q", got, value)
		}
		return nil
	}, "member %d reads %s in %s", m.id, key, database)
}
