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

// Package serviceprincipal defines go-xkms's node-sanctioned service
// principal (go-qrdb node.WithServicePrincipal) and its least-privilege
// grant. embeddednode.NewNode configures it on every node it builds; xkms's
// own in-process calls into the node run as it through Node.ServiceContext.
// It is a leaf package so test helpers can build a node configured exactly
// as production's without importing embeddednode's dependency tree.
package serviceprincipal

import (
	"sync"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
)

// Name is the service principal's name. xkms's own calls into the embedded
// node run as it: persisting through its storage backend (keys, CA state,
// signing keys) and taking the leases that serialize its OIDC credential
// refreshes. go-qrdb audits it as "qrdb-service:xkms" in the system tenant.
// A call made on behalf of an authenticated request never runs as it.
const Name = "xkms"

// grant is the principal's whole authority: exactly the permissions xkms's
// own calls exercise, never a wildcard.
//
//   - kv:get, kv:put, kv:delete, kv:list, kv:exists -- the storage backend
//     (pkg/storage/qrdb.Backend) every xkms subsystem persists through.
//   - lease:grant, lease:revoke, lease:keepalive -- the OIDC credential
//     locker takes and releases a refresh lease, and the refresh scheduler
//     renews its leadership lease (pkg/oidc/credential).
//   - transaction:execute -- go-qrdb takes a lease with a compare-and-swap
//     transaction, and the storage backend's guarded writes fall back to
//     one where the transport lacks the guarded verbs.
//   - databases:create -- the datastore ensures each feature's named
//     database exists before serving its DAOs (datastore.DatabaseKVStore).
//   - index:create, index:query -- a feature DAO registers the indexes its
//     entity declares and looks entities up through them.
//   - kv:range -- a feature DAO's paged listing (ForEachPage) scans its
//     entity type's keys, as pkcs11state.Store.List does.
//   - admin:shard_state -- a clustered xkmsd waits for its shard's leader
//     before serving (Server.waitForClusterLeader); the leader query is a
//     shard-state read.
//   - admin:peers -- a clustered xkmsd names the leader's API address in a
//     not-leader response (Server's clusterClientAdapter); the address is
//     read from the shard's peer list.
//   - users:create, users:read, users:update -- the WebAuthn relying party's ceremonies read, create and update accounts.
//   - vlog:list, vlog:create, vlog:append -- the CA writes each issued
//     certificate's cert-issued entry, naming its tenant, to the system
//     tenant's issuance log (pkg/ca/tlog.IssuanceLog), creating the log on
//     first use.
//   - vlog:get -- the node reads the issuance log's entries back (the CA's
//     audit of what it logged).
//   - vlog:create, vlog:append -- the CA transparency log
//     (tlog.NodeAppender) also creates its log when missing and appends
//     each entry.
//   - vlog:sign_head -- the transparency log verbs sign the current head of
//     a tenant's log when its stored checkpoint is missing or older than
//     the tree (pkg/xkms.XKMSService.TransparencyLogHead).
var grant = []qrdbsdk.Permission{
	"kv:get",
	"kv:put",
	"kv:delete",
	"kv:list",
	"kv:range",
	"kv:exists",
	"lease:grant",
	"lease:revoke",
	"lease:keepalive",
	"transaction:execute",
	"databases:create",
	"index:create",
	"index:query",
	"admin:shard_state",
	"admin:peers",
	"users:create",
	"users:read",
	"users:update",
	"vlog:list",
	"vlog:create",
	"vlog:append",
	"vlog:get",
	"vlog:sign_head",
}

var registerOnce sync.Once

// Grant returns a copy of the permissions granted to the principal.
func Grant() []qrdbsdk.Permission {
	return append([]qrdbsdk.Permission(nil), grant...)
}

// Option returns the node option that configures the principal, registering
// its grant with go-qrdb first. The grant is process-wide and registered
// once, however many nodes the process builds.
func Option() qrdbnode.NodeOption {
	registerOnce.Do(func() {
		qrdbsdk.RegisterPermissionRoleGrant(Name, grant...)
	})
	return qrdbnode.WithServicePrincipal(Name)
}

// clusterGrant is what the principal additionally holds on a member of a Raft
// cluster, where the datastore keeps every named database on Raft
// (datastore.WithClustered):
//
//   - databases:create_raft -- creating a named database on Raft.
//   - databases:read -- reading the backend a database is recorded on, so
//     one that a single member serves is refused.
//   - databases:list -- reading every recorded database before a member
//     reports ready, so one that no feature opens at start is refused too.
//
// It is registered under clusterRole alone, so the principal of a standalone
// node never holds it, not even in a process that also hosts a member.
var clusterGrant = []qrdbsdk.Permission{
	"databases:create_raft",
	"databases:read",
	"databases:list",
}

var registerClusterOnce sync.Once

// ClusterGrant returns a copy of the permissions ClusteredOption adds.
func ClusterGrant() []qrdbsdk.Permission {
	return append([]qrdbsdk.Permission(nil), clusterGrant...)
}

// clusterRole is the name a clustered node's principal runs under. go-qrdb
// keys a principal's grant by its name and keeps grants process-wide, so a
// member needs a name other than Name to hold more than a standalone node
// does. go-qrdb audits it as "qrdb-service:xkms-cluster-member".
const clusterRole = "xkms-cluster-member"

// ClusteredOption is Option for a clustered node: its principal has a role of
// its own, which holds Grant and ClusterGrant. Both are registered once per
// process.
func ClusteredOption() qrdbnode.NodeOption {
	registerClusterOnce.Do(func() {
		qrdbsdk.RegisterPermissionRoleGrant(clusterRole, append(Grant(), clusterGrant...)...)
	})
	return qrdbnode.WithServicePrincipal(clusterRole)
}

// ceremonyGrant is what the principal additionally holds during `xkmsd init`,
// whose admin enrollment is xkms's own work with no end user behind it yet:
//
//   - users:get_by_cert_thumbprint -- resolving the administrator first-boot
//     just created from its certificate's SPKI thumbprint.
//   - user_authfactors:add -- persisting the administrator's enrolled login
//     factors.
//
// It is registered only by the init process (RegisterCeremonyGrant), so a
// running xkmsd's principal never holds it.
var ceremonyGrant = []qrdbsdk.Permission{
	"users:get_by_cert_thumbprint",
	"user_authfactors:add",
}

var registerCeremonyOnce sync.Once

// CeremonyGrant returns a copy of the permissions RegisterCeremonyGrant adds.
func CeremonyGrant() []qrdbsdk.Permission {
	return append([]qrdbsdk.Permission(nil), ceremonyGrant...)
}

// RegisterCeremonyGrant adds the init ceremony's permissions to the
// principal, once per process. Only `xkmsd init` calls it; go-qrdb honours
// the grant from the next Node.ServiceContext on.
func RegisterCeremonyGrant() {
	registerCeremonyOnce.Do(func() {
		qrdbsdk.RegisterPermissionRoleGrant(Name, ceremonyGrant...)
	})
}
