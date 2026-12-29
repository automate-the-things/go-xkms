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

package serviceprincipal

import (
	"context"
	"strings"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newNode boots a real in-memory standalone qrdb node with no network
// protocols, configured with opts.
func newNode(t *testing.T, opts ...qrdbnode.NodeOption) *qrdbnode.Node {
	t.Helper()
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	cfg.Seal.Enabled = false

	node, err := qrdbnode.NewStandaloneNode(context.Background(), cfg, nil, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })
	return node
}

// TestOption_InternalCallsSucceed proves every call xkms makes on its own
// behalf is inside the grant: the storage backend's KV verbs and the OIDC
// credential service's lease acquire, renew and release.
func TestOption_InternalCallsSucceed(t *testing.T) {
	node := newNode(t, Option())
	ctx, err := node.ServiceContext(context.Background())
	require.NoError(t, err)

	kv := node.Client().KV()
	require.NoError(t, kv.Put(ctx, "xkms/test/a", []byte("v")))
	got, err := kv.Get(ctx, "xkms/test/a")
	require.NoError(t, err)
	assert.Equal(t, []byte("v"), got)
	exists, err := kv.Exists(ctx, "xkms/test/a")
	require.NoError(t, err)
	assert.True(t, exists)
	keys, err := kv.List(ctx, "xkms/test/")
	require.NoError(t, err)
	assert.Equal(t, []string{"xkms/test/a"}, keys)
	pairs, err := kv.Scan(ctx, "xkms/test/")
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{"xkms/test/a": []byte("v")}, pairs)
	require.NoError(t, kv.Delete(ctx, "xkms/test/a"))

	coord, err := node.Client().Coordination()
	require.NoError(t, err)
	lease, err := coord.AcquireLease(ctx, "xkms/test/lease", time.Minute)
	require.NoError(t, err)
	require.NoError(t, lease.Renew(ctx))
	require.NoError(t, lease.Release(ctx))
}

// TestOption_EnsuresAFeatureDatabase proves the principal can do what the
// datastore does to open a feature's go-qrdb database for its DAOs
// (pkg/datastore DatabaseKVStore): look it up, create it when absent, and
// read and write through the database-scoped store.
func TestOption_EnsuresAFeatureDatabase(t *testing.T) {
	node := newNode(t, Option())
	ctx, err := node.ServiceContext(context.Background())
	require.NoError(t, err)

	// The datastore's ensure needs only databases:create: a refused lookup
	// falls through to the create, and creating a database that exists
	// answers DBAlreadyExistsError, which the ensure reads as success.
	db := node.Client().Database()
	_, err = db.GetDatabase(ctx, "feature")
	var denied *qrdbsdk.PermissionDeniedError
	require.ErrorAs(t, err, &denied, "the grant carries no databases:read")
	req := qrdbtransport.CreateDatabaseRequest{Name: "feature", Backend: "memory"}
	_, err = db.CreateDatabase(ctx, req)
	require.NoError(t, err)
	_, err = db.CreateDatabase(ctx, req)
	var exists *qrdbsdk.DBAlreadyExistsError
	require.ErrorAs(t, err, &exists)

	scoped, err := node.Client().DatabaseScoped("feature")
	require.NoError(t, err)
	kv := scoped.KVStore()
	require.NoError(t, kv.Put(ctx, "k", []byte("v")))
	got, err := kv.Get(ctx, "k")
	require.NoError(t, err)
	assert.Equal(t, []byte("v"), got)
}

// TestOption_ListsTheShardPeers proves the principal may read the shard's peer
// list, which is where a follower finds the leader it names in a not-leader
// response. A standalone node has no shard, so the call fails on that and not
// on permission.
func TestOption_ListsTheShardPeers(t *testing.T) {
	node := newNode(t, Option())
	ctx, err := node.ServiceContext(context.Background())
	require.NoError(t, err)

	_, err = node.Client().Cluster().LeaderEndpoint(ctx, 1, qrdbsdk.APIProtocolREST)
	require.Error(t, err)
	var denied *qrdbsdk.PermissionDeniedError
	require.NotErrorAs(t, err, &denied)
}

// TestOption_CallOutsideGrantIsRefused proves the grant is least privilege:
// the principal cannot do what xkms never does on its own behalf.
func TestOption_CallOutsideGrantIsRefused(t *testing.T) {
	node := newNode(t, Option())
	ctx, err := node.ServiceContext(context.Background())
	require.NoError(t, err)

	_, err = node.Client().Database().ListDatabases(ctx)
	var denied *qrdbsdk.PermissionDeniedError
	require.ErrorAs(t, err, &denied)
}

// TestOption_UnboundCallIsNotThePrincipal proves the principal is not
// ambient: a call on a context ServiceContext did not derive -- a request's
// context -- keeps that context's identity, here none, and is refused.
func TestOption_UnboundCallIsNotThePrincipal(t *testing.T) {
	node := newNode(t, Option())

	_, err := node.Client().KV().Get(context.Background(), "xkms/test/a")
	require.ErrorIs(t, err, qrdbsdk.ErrUnauthenticated)
}

// TestServiceContext_NoPrincipal proves a node built without Option has no
// principal to run as.
func TestServiceContext_NoPrincipal(t *testing.T) {
	node := newNode(t)

	_, err := node.ServiceContext(context.Background())
	require.ErrorIs(t, err, qrdbnode.ErrNoServicePrincipal)
}

func TestGrant_IsLeastPrivilegeCopy(t *testing.T) {
	got := Grant()
	assert.Equal(t, grant, got)
	for _, p := range got {
		assert.NotContains(t, string(p), "*", "the grant never holds a wildcard")
	}
	// Tenant ceremonies read the invited or logging-in account (#2319).
	assert.Contains(t, Grant(), qrdbsdk.Permission("users:read"))

	got[0] = "admin:*"
	assert.NotEqual(t, got[0], Grant()[0], "Grant returns a copy")
}

// TestGrant_UsersPermissionsAreTheWebAuthnCeremonySet asserts the grant's
// users permissions are exactly those the WebAuthn store's ceremonies call:
// GetUser/GetUserByEmail (read), CreateUser (create), UpdateUser (update).
func TestGrant_UsersPermissionsAreTheWebAuthnCeremonySet(t *testing.T) {
	var users []string
	for _, p := range Grant() {
		if strings.HasPrefix(string(p), "users:") {
			users = append(users, string(p))
		}
	}
	assert.ElementsMatch(t, []string{"users:create", "users:read", "users:update"}, users)
}

// TestGrant_VlogPermissionsAreTheTransparencyLogSet pins the vlog
// permissions to the ones the CA's transparency logs exercise: NodeAppender
// creates and appends; the issuance log (tlog.IssuanceLog) lists, creates
// and appends, and the node reads its entries back; the transparency log
// verbs sign a head.
func TestGrant_VlogPermissionsAreTheTransparencyLogSet(t *testing.T) {
	var vlog []string
	for _, p := range Grant() {
		if strings.HasPrefix(string(p), "vlog:") {
			vlog = append(vlog, string(p))
		}
	}
	assert.ElementsMatch(t, []string{"vlog:append", "vlog:create", "vlog:get", "vlog:list", "vlog:sign_head"}, vlog)
}

// TestRegisterCeremonyGrant_AuthorizesAdminLookup proves the ceremony grant
// reaches the principal: the cert-thumbprint lookup `xkmsd init` makes is
// authorized, so an unknown thumbprint fails as not-found, never as denied.
func TestRegisterCeremonyGrant_AuthorizesAdminLookup(t *testing.T) {
	node := newNode(t, Option())
	RegisterCeremonyGrant()
	ctx, err := node.ServiceContext(context.Background())
	require.NoError(t, err)

	_, err = node.Client().Users().GetUserByCertThumbprint(ctx, "unknown-thumbprint")
	require.Error(t, err)
	var denied *qrdbsdk.PermissionDeniedError
	assert.NotErrorAs(t, err, &denied)
}

func TestCeremonyGrant_IsLeastPrivilegeCopy(t *testing.T) {
	got := CeremonyGrant()
	assert.Equal(t, ceremonyGrant, got)
	for _, p := range got {
		assert.NotContains(t, string(p), "*", "the ceremony grant never holds a wildcard")
		assert.NotContains(t, Grant(), p, "a running xkmsd's grant never holds a ceremony permission")
	}

	got[0] = "admin:*"
	assert.NotEqual(t, got[0], CeremonyGrant()[0], "CeremonyGrant returns a copy")
}

// TestClusterGrant_IsLeastPrivilegeCopy pins what a cluster member's
// principal holds beyond a standalone node's, and that Grant has none of it.
func TestClusterGrant_IsLeastPrivilegeCopy(t *testing.T) {
	got := ClusterGrant()
	assert.ElementsMatch(t, []qrdbsdk.Permission{"databases:create_raft", "databases:read", "databases:list"}, got)
	for _, p := range got {
		assert.NotContains(t, Grant(), p, "a standalone xkmsd's grant never holds a cluster permission")
	}

	got[0] = "admin:*"
	assert.NotEqual(t, got[0], ClusterGrant()[0], "ClusterGrant returns a copy")
}

// TestClusteredOption_GrantStaysWithTheMember proves the cluster grant
// authorizes a member's principal and no other: a standalone node opened later
// in the same process is refused every permission of it.
func TestClusteredOption_GrantStaysWithTheMember(t *testing.T) {
	// calls makes one call for each permission of ClusterGrant.
	calls := func(node *qrdbnode.Node) map[qrdbsdk.Permission]error {
		ctx, err := node.ServiceContext(context.Background())
		require.NoError(t, err)
		db := node.Client().Database()
		_, createErr := db.CreateDatabase(ctx, qrdbtransport.CreateDatabaseRequest{Name: "feature", Backend: "raft"})
		_, readErr := db.GetDatabase(ctx, "feature")
		_, listErr := db.ListDatabases(ctx)
		return map[qrdbsdk.Permission]error{
			"databases:create_raft": createErr,
			"databases:read":        readErr,
			"databases:list":        listErr,
		}
	}

	member := calls(newNode(t, ClusteredOption()))
	standalone := newNode(t, Option())
	refused := calls(standalone)
	for _, p := range ClusterGrant() {
		require.Contains(t, member, p, "a call exercises each permission")
		var denied *qrdbsdk.PermissionDeniedError
		assert.NotErrorAs(t, member[p], &denied, "member: %s", p)
		assert.ErrorAs(t, refused[p], &denied, "standalone: %s", p)
	}

	// The member's principal still holds what every node's does.
	node := newNode(t, ClusteredOption())
	ctx, err := node.ServiceContext(context.Background())
	require.NoError(t, err)
	require.NoError(t, node.Client().KV().Put(ctx, "xkms/test/member", []byte("v")))
}
