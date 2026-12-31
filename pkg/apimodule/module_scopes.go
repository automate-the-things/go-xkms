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

package apimodule

import (
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	sshtenancy "github.com/jeremyhahn/go-xkms/pkg/ssh/tenancy"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// ---------------------------------------------------------------------------
// Tenancy scope of the permissions xkms OWNS
//
// go-qrdb#504 removed the implicit self-scope: a permission with no declared
// scope is no longer admitted as ScopeSelf, it is refused, and rbac's
// ListPermissions fails on the first unscoped permission an identity holds —
// which fails token issuance, not just the one call. Under go-qrdb
// v0.19.0-alpha a go-quicbaas login for any role carrying keys:read was
// rejected with "permission: no scope declared for keys:read" (keys:read has
// since been retired: go-xkms#1249 replaced it and keys:write with the
// ordinary per-verb keys:create/get/list/update/delete CRUD actions qrdb
// already declares scope for).
//
// pkg/auth/permissions.go states that most of xkms's resource:action pairs
// mirror qrdb's canonical registry, so qrdb's own self_scope.go /
// tenant_scope.go declare the scope of nearly all of them. The ten below are
// the exceptions — names qrdb does not declare, so xkms owns them and must
// declare their reach itself.
//
// PIN EACH MEMBER, NOT THE FAMILY — go-qrdb self_scope.go's rule. Every
// permission is named individually rather than swept in through a family
// helper, because a helper that later gains a member would tag that member
// silently, and the gate would stay green over a decision nobody made.
//
// DECLARE ONLY WHAT XKMS OWNS. RegisterPermissionScope overwrites, and it is
// called after qrdb's package init(). Re-declaring a name qrdb already
// declares would let xkms silently widen an upstream decision — if qrdb
// later narrowed certs:revoke to tenant-only, an xkms re-declaration would
// put it back. TestModuleDeclaresOnlyItsOwnScopes fails on any such entry.
// ---------------------------------------------------------------------------

// selfScopedPermissions returns the permissions xkms declares ScopeSelf: the
// permission acts on the identity's own tenant, lifted across all tenants for
// a system-tenant identity. That is the reach all four had before go-qrdb#504
// removed the implicit default, so declaring it changes no deployment's
// authorization outcome — it restores the one the omission used to supply,
// as a decision a reader can see.
//
// Each is ScopeSelf for the same reason: its siblings are. A scope narrower
// than the family it belongs to would deny reach the family's more powerful
// members still have, which is incoherent rather than safe.
func selfScopedPermissions() []qrdbsdk.Permission {
	return []qrdbsdk.Permission{
		// keys:update gates the compare-and-swap routes on the PKCS#11 state
		// store and the platform-sealed store's reseal-in-place operation
		// (PKCS11StateCAS, SealStoreReseal). go-xkms#1249 retired the coarse
		// keys:read/keys:write pair those two stores used to share with
		// every other keys:* mutation and read: PKCS11StatePut/PutIfAbsent,
		// PKCS11StateGet/List, and SealStorePut/Get/List/Status now carry
		// the ordinary per-verb keys:create/get/list/delete actions qrdb
		// itself declares ScopeSelf for, leaving keys:update as the one name
		// in this family qrdb does not declare (qrdb's keys:* vocabulary has
		// no update member; see pkg/auth/permissions.go). It holds the same
		// SYSTEM-barrier-state reach keys:read/write held: strictly less
		// than keys:delete and keys:import, both ScopeSelf in qrdb.
		xkms.PermissionKeysUpdate,

		// The interceptor-only KeystoreService RPCs each hold their own
		// keys:* permission (pkg/xkms permissions_keys.go), which qrdb does
		// not declare. Each acts within the identity's own tenant -- the
		// health report and the algorithm list name no tenant data, the
		// secure-ECDH and resident-key RPCs act on the caller's own session,
		// the WebAuthn ceremonies and invitation redemption on the caller's
		// own tenant -- lifted across all tenants for a system-tenant
		// identity, which is ScopeSelf like the keys:* verbs qrdb declares.
		xkms.PermissionKeysHealth,
		xkms.PermissionKeysAlgorithms,
		xkms.PermissionKeysDeriveECDHSecure,
		xkms.PermissionKeysUseResident,
		xkms.PermissionKeysDestroyResident,
		xkms.PermissionKeysGenerateEphemeralECDH,
		xkms.PermissionKeysWebAuthnBeginRegistration,
		xkms.PermissionKeysWebAuthnFinishRegistration,
		xkms.PermissionKeysWebAuthnBeginAuthentication,
		xkms.PermissionKeysWebAuthnFinishAuthentication,
		xkms.PermissionKeysInviteGet,
		xkms.PermissionKeysInviteBeginRegistration,
		xkms.PermissionKeysInviteFinishRegistration,
		xkms.PermissionKeysInviteActivatePIV,

		// bootstrap:read reports the trust-bootstrap listener's own public
		// keys (go-xkms#632). The listener is process-wide, not per-tenant,
		// so it holds the same reach as seal:status: a tenant-local Admin
		// sees it for its own tenant, and the system-tenant rule lifts that
		// to every tenant for a system member. qrdb does not declare this
		// name; xkms owns it.
		qrdbsdk.Permission(auth.ResourceBootstrap + ":" + auth.ActionRead),

		// tpm_policy:* is named TPM policy management (pkg/tpmpolicy):
		// the policies a tenant's TPM keys and sealed objects are bound to,
		// and the tenant's policy authority. Every call acts on the
		// identity's own tenant -- XKMSService binds it -- and a
		// system-tenant identity may address any tenant, which is ScopeSelf.
		// qrdb does not declare this name; xkms owns it. PIN EACH MEMBER: a
		// family helper here would tag a future action nobody reviewed.
		qrdbsdk.Permission(auth.ResourceTPMPolicy + ":" + auth.ActionCreate),
		qrdbsdk.Permission(auth.ResourceTPMPolicy + ":" + auth.ActionGet),
		qrdbsdk.Permission(auth.ResourceTPMPolicy + ":" + auth.ActionList),
		qrdbsdk.Permission(auth.ResourceTPMPolicy + ":" + auth.ActionUpdate),
		qrdbsdk.Permission(auth.ResourceTPMPolicy + ":" + auth.ActionRevoke),
		qrdbsdk.Permission(auth.ResourceTPMPolicy + ":" + auth.ActionVerify),
		qrdbsdk.Permission(auth.ResourceTPMPolicy + ":" + auth.ActionDelete),
		qrdbsdk.Permission(auth.ResourceTPMPolicy + ":" + auth.ActionRotate),

		// oidc_credentials:* is server-side OIDC credential management
		// (pkg/oidc/credential). Every call acts in the identity's own
		// tenant, and a system-tenant identity may address any tenant's
		// SHARED credentials -- never a personal one, which the credential
		// service refuses to everyone but its owner -- which is ScopeSelf.
		// qrdb does not declare this name; xkms owns it.
		qrdbsdk.Permission(auth.ResourceOIDCCredentials + ":" + auth.ActionCreate),
		qrdbsdk.Permission(auth.ResourceOIDCCredentials + ":" + auth.ActionGet),
		qrdbsdk.Permission(auth.ResourceOIDCCredentials + ":" + auth.ActionList),
		qrdbsdk.Permission(auth.ResourceOIDCCredentials + ":" + auth.ActionUpdate),
		qrdbsdk.Permission(auth.ResourceOIDCCredentials + ":" + auth.ActionDelete),
		qrdbsdk.Permission(auth.ResourceOIDCCredentials + ":" + auth.ActionToken),

		// peer_attestation:* is the attested-caller verbs
		// (pkg/attestation/peergate): a caller asks for a challenge and
		// answers it with a TPM quote. Both act only on the caller's own
		// evidence -- the record is keyed by the verified client certificate
		// of the caller's own connection -- so no identity reaches another's,
		// which is ScopeSelf. qrdb does not declare this name; xkms owns it.
		qrdbsdk.Permission(auth.ResourcePeerAttestation + ":" + auth.ActionChallenge),
		qrdbsdk.Permission(auth.ResourcePeerAttestation + ":" + auth.ActionSubmit),

		// ssh:service admits a caller to service-scoped SSH assets, which no
		// user owns (pkg/scope Service; checked in pkg/ssh/tenancy). It is
		// ScopeSelf like its siblings ssh:read/write/delete, which qrdb
		// declares: a tenant identity reaches its own tenant's service
		// assets, a system-tenant identity any tenant's. qrdb does not
		// declare this name; xkms owns it.
		sshtenancy.PermissionService,

		// certs:issue_service admits a SignCSR request for the svc SPIFFE
		// kind (checked in pkg/xkms SignCSR, go-xkms#1659). It is ScopeSelf
		// like certs:issue, which qrdb declares: the service binds the
		// request to the caller's own tenant, so a tenant identity mints svc
		// identities only in its own trust domain. qrdb does not declare
		// this name; xkms owns it.
		xkms.PermissionCertsIssueService,

		// attestation_signing_keys:bind changes which key signs one of a
		// tenant's repositories (pkg/xkms SetSigningKeyBinding,
		// go-xkms#1697). The service binds every call to the caller's own
		// tenant, so a tenant identity rebinds only its own repositories and
		// a system-tenant identity any tenant's, which is ScopeSelf. qrdb
		// does not declare this name; xkms owns it.
		qrdbsdk.Permission(auth.ResourceAttestationSigningKeys + ":" + auth.ActionBind),

		// attestation_signing_keys:get and :list read a tenant's bindings and
		// resolve the key that signs one of its repositories (pkg/xkms
		// GetSigningKeyBinding, ListSigningKeyBindings, ResolveSigningKey).
		// The service binds them to the caller's own tenant like bind, which
		// is ScopeSelf; xkms owns these names too.
		qrdbsdk.Permission(auth.ResourceAttestationSigningKeys + ":" + auth.ActionGet),
		qrdbsdk.Permission(auth.ResourceAttestationSigningKeys + ":" + auth.ActionList),

		// attestation_signing_keys:sign signs a CoRIM with the key resolved
		// for one of the caller's own tenant's repositories (pkg/xkms
		// SignReleaseCoRIM), bound like bind; xkms owns this name too.
		qrdbsdk.Permission(auth.ResourceAttestationSigningKeys + ":" + auth.ActionSign),
		// attestation_endorsements:*, attestation_reference_values:* and
		// attestation_verifier:verify are the attestation Verifier's verbs
		// (pkg/attestation/appraisal, go-xkms#1660): storing, reading,
		// listing and removing a tenant's trust anchors and signed CoRIM
		// baselines, and appraising a TPM quote against them. The service
		// binds every call to the caller's own tenant, so each is ScopeSelf;
		// qrdb does not declare these names, xkms owns them.
		qrdbsdk.Permission(auth.ResourceAttestationEndorsements + ":" + auth.ActionCreate),
		qrdbsdk.Permission(auth.ResourceAttestationEndorsements + ":" + auth.ActionDelete),
		qrdbsdk.Permission(auth.ResourceAttestationEndorsements + ":" + auth.ActionList),
		qrdbsdk.Permission(auth.ResourceAttestationReferenceValues + ":" + auth.ActionCreate),
		qrdbsdk.Permission(auth.ResourceAttestationReferenceValues + ":" + auth.ActionDelete),
		qrdbsdk.Permission(auth.ResourceAttestationReferenceValues + ":" + auth.ActionGet),
		qrdbsdk.Permission(auth.ResourceAttestationReferenceValues + ":" + auth.ActionList),
		qrdbsdk.Permission(auth.ResourceAttestationVerifier + ":" + auth.ActionVerify),

		// transparency_log:* reads and appends to a tenant's transparency logs
		// (pkg/xkms servicer_tlog.go). The service binds every call to the
		// caller's own tenant and refuses any other, so each is ScopeSelf like
		// qrdb's vlog:* verbs; xkms owns these names.
		transparencyLogReadPermission,
		qrdbsdk.Permission(auth.ResourceTransparencyLog + ":" + auth.ActionAppendExternal),
		qrdbsdk.Permission(auth.ResourceTransparencyLog + ":" + auth.ActionAppendManifestHead),
		qrdbsdk.Permission(auth.ResourceTransparencyLog + ":" + auth.ActionRevokeManifestHead),
		qrdbsdk.Permission(auth.ResourceTransparencyLog + ":" + auth.ActionAppendManifestDeclaration),
		qrdbsdk.Permission(auth.ResourceTransparencyLog + ":" + auth.ActionRevokeManifestDeclaration),
		qrdbsdk.Permission(auth.ResourceTransparencyLog + ":" + auth.ActionAppendRegistryRevision),

		// passwords:administer_shared overrides ownership of a shared
		// password-vault entry. The vault is the caller's tenant's store, so
		// a tenant Admin or SO overrides only in its own tenant: ScopeSelf,
		// like qrdb's own passwords:* verbs. qrdb does not declare this
		// name; xkms owns it.
		xkms.PermissionPasswordsAdministerShared,

		// acme_endorsements:approve is the endorse permission (go-xkms#2616):
		// approving a device's endorse-01 request in the tenant the approve
		// route reaches. The handler refuses a tenant other than the
		// caller's own unless the caller is a system-tenant identity, like
		// qrdb's own acme_eab:create, which is ScopeSelf. qrdb does not
		// declare this name; xkms owns it.
		qrdbsdk.Permission(auth.ResourceACMEEndorsements + ":" + auth.ActionApprove),

		// acme_endorsements:waive_evidence changes whether a tenant's
		// endorse-01 accepts an answer without hardware evidence
		// (go-xkms#2819): the caller's own tenant's setting, or any tenant's
		// for a system-tenant identity, like the setting's route.
		qrdbsdk.Permission(auth.ResourceACMEEndorsements + ":" + auth.ActionWaiveEvidence),

		// acme_device_configurations:configure is the configure-devices
		// permission (go-xkms#2615): defining or deleting a device
		// configuration in the tenant the route reaches. The handler refuses a
		// tenant other than the caller's own unless the caller is a
		// system-tenant identity, like acme_endorsements:approve. qrdb does
		// not declare this name; xkms owns it.
		qrdbsdk.Permission(auth.ResourceACMEDeviceConfigurations + ":" + auth.ActionConfigure),

		// crypto_policy:get and crypto_policy:update read and write the crypto
		// policies (go-xkms#3211): the caller's own tenant policy, and the
		// operator policy every tenant's is bounded by. The service refuses
		// another tenant's policy, and any write of the operator policy,
		// unless the caller is a system-tenant identity. qrdb does not
		// declare this name; xkms owns it.
		qrdbsdk.Permission(auth.ResourceCryptoPolicy + ":" + auth.ActionGet),
		qrdbsdk.Permission(auth.ResourceCryptoPolicy + ":" + auth.ActionUpdate),
	}
}

// crossScopedPermissions returns the permissions xkms declares ScopeCross:
// exercisable only by a system-tenant identity.
//
// tenants:set_tpm_mode changes a tenant's TPM mode and starts or stops its
// vTPM. The physical TPM belongs to the system tenant, and a tenant cannot
// be allowed to move its own objects onto -- or off -- it, so only a
// platform operator may hold it. qrdb does not declare this name; xkms owns
// it.
//
// trust_roots:* manages the platform trust-root store
// (pkg/attestation/truststore): the CA, TCG EK, Android, IDevID and image
// signer roots every attestation verifier anchors on. The store is
// process-wide and the service refuses a tenant-scoped caller, so only a
// platform operator may hold any member. qrdb does not declare this name;
// xkms owns it. PIN EACH MEMBER: a family helper here would tag a future
// action nobody reviewed.
//
// trust:publish_dane and trust:auto_import_aia are the trust write verbs a
// consumer serves (pkg/auth ResourceTrust): publishing the CA's DANE TLSA
// records to the platform's DNS zone and importing an issuer CA into the
// platform trust pool. Both change state every tenant relies on, so only a
// platform operator may hold them. qrdb does not declare this name; xkms
// owns it.
func crossScopedPermissions() []qrdbsdk.Permission {
	return []qrdbsdk.Permission{
		qrdbsdk.Permission(auth.ResourceTenants + ":" + auth.ActionSetTPMMode),
		qrdbsdk.Permission(auth.ResourceTrustRoots + ":" + auth.ActionList),
		qrdbsdk.Permission(auth.ResourceTrustRoots + ":" + auth.ActionGet),
		qrdbsdk.Permission(auth.ResourceTrustRoots + ":" + auth.ActionImport),
		qrdbsdk.Permission(auth.ResourceTrustRoots + ":" + auth.ActionUpdate),
		qrdbsdk.Permission(auth.ResourceTrustRoots + ":" + auth.ActionDelete),
		qrdbsdk.Permission(auth.ResourceTrust + ":" + auth.ActionPublishDANE),
		qrdbsdk.Permission(auth.ResourceTrust + ":" + auth.ActionAutoImportAIA),
	}
}
