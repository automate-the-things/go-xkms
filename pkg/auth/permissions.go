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

package auth

// Resource and action identifiers for the xkms API authorization surface.
// Several of them (backends, tenants, seal, barrier, tenant_barrier,
// ceremony, credentials, device, admin) mirror names in go-qrdb's canonical
// permission registry (pkg/permission/constants.go), so a route decorator's
// resource:action pair maps directly onto a qrdb role grant. go-qrdb's SDK
// re-exports no backends constant; the other families' gates have not yet
// moved to their qrdbsdk.Permission* constants.
//
// A small number of resources have no qrdb counterpart at all — qrdb's
// registry simply does not know the name — so xkms both mints and scopes
// them itself: bootstrap (the trust-bootstrap listener's own public keys,
// go-xkms#632), tpm_policy (named TPM policies), peer_attestation (the
// attested-caller gate's evidence collection) and tenants:set_tpm_mode.
// pkg/apimodule/module_scopes.go registers each one's tenancy scope
// explicitly for the same reason it does for the four
// keys/ssh exceptions documented there: go-qrdb#504 refuses to admit an
// unscoped permission at all, rather than default it to ScopeSelf.
//
// This file is the ONLY authorization vocabulary in the xkms process. A
// transport must never declare its own resource or action string: two tables
// expressing the same vocabulary drift silently, because a retyped pair simply
// stops matching the grant with no compile error and no test failure.
//
// Where go-qrdb's SDK re-exports a permission, the gate names the
// qrdbsdk.Permission* constant instead of a pair from this file, so the name
// is go-qrdb's own. Every users:* and roles:* gate (REST, gRPC, MCP and the
// ACME admin tenant routes) names qrdbsdk.PermissionUsers*/PermissionRoles*,
// every pin:*, piv:*, ssh:* and passwords:* gate (REST, gRPC and MCP)
// names qrdbsdk.PermissionPIN*/PermissionPIV*/PermissionSSH*/
// PermissionPasswords*, and every certs:* gate (REST, gRPC, MCP and the ACME
// admin certificate routes) names qrdbsdk.PermissionCerts*, every keys:*
// gate names qrdbsdk.PermissionKeys*, and the ACME admin audit and status
// routes name qrdbsdk.PermissionAuditRead and qrdbsdk.PermissionAdminStatus.
// This file therefore declares no keys, users, roles, pin, piv, ssh,
// passwords or certs resource, and none of those eight families' own
// actions (TestVocabulary_NoGoQRDBFamilyNames).
//
// The names of the go-qrdb families outside those eight (audit, the ACME
// administration objects, the CA hierarchy, backup, admin:status and
// acme_accounts:disable) stay exported for the callers that use them, even
// where this module's own gates name the qrdbsdk.Permission* constant
// (TestVocabulary_KeepsTheExportsOutsideTheRow).
//
// The xkms-only permissions in those families stay module registrations
// that xkms declares itself, because go-qrdb's SDK has no constant for them:
// pkg/xkms declares keys:update and certs:issue_service and
// passwords:administer_shared, pkg/ssh/tenancy declares ssh:service, and
// this file keeps admin:capabilities (ResourceAdmin, ActionCapabilities).
const (
	// Resources.
	ResourceBackends = "backends"
	ResourceTenants  = "tenants"
	ResourceAdmin    = "admin"
	ResourceSeal     = "seal"
	ResourceBarrier  = "barrier"

	// ResourceTPMPolicy is named TPM policy management (pkg/tpmpolicy):
	// creating, reading, updating, revoking, verifying and deleting the
	// policies a tenant's TPM keys and sealed objects are bound to, and
	// rotating the tenant's policy authority. go-qrdb's canonical registry
	// has no permission family for it, so xkms owns the name and declares
	// its tenancy scope (pkg/apimodule/module_scopes.go).
	ResourceTPMPolicy = "tpm_policy"

	// ResourceOIDCCredentials is server-side OIDC credential management
	// (pkg/oidc/credential): named OAuth/OIDC logins the server holds and
	// refreshes. Its token action (oidc_credentials:token) serves a current
	// access token, so it is granted apart from reading a credential's
	// metadata. go-qrdb's canonical registry has no permission family for
	// it, so xkms owns the name and declares its tenancy scope
	// (pkg/apimodule/module_scopes.go).
	ResourceOIDCCredentials = "oidc_credentials"

	// The vault families (pin, piv, ssh, passwords) are each their own
	// qrdb resource family, so a deployment can mint a role that reaches,
	// for example, the SSH vault without also reaching the password vault.
	// Their gates name go-qrdb's qrdbsdk.PermissionPIN*/PermissionPIV*/
	// PermissionSSH*/PermissionPasswords* constants, so this file declares
	// no vault resource; pkg/ssh/tenancy declares the xkms-owned
	// ssh:service and pkg/xkms the xkms-owned passwords:administer_shared.

	// ResourceTenantBarrier is a single tenant's own barrier, distinct from
	// the system barrier (seal:*). Mirrors the qrdb
	// permission.TenantBarrier* family.
	ResourceTenantBarrier = "tenant_barrier"

	// ResourceCeremony is the first-boot initialization ceremony: officer
	// enrollment, certificate and Shamir-share claims, and CSR signing.
	ResourceCeremony = "ceremony"

	// ResourceCredentials is the credential-submission surface used during the
	// ceremony and barrier unseal (strategy discovery plus factor submission).
	ResourceCredentials = "credentials"

	// ResourceBootstrap is the trust-bootstrap listener's own public
	// identity: the Noise_NK and P-256 static public keys
	// (pkg/server/bootstrap_key_custody.go), reported read-only so an
	// administrator can distribute them to first-contact clients. It is
	// distinct from ResourceCeremony/ResourceCredentials, which gate the
	// unseal/enrollment ceremony rather than this always-on listener.
	ResourceBootstrap = "bootstrap"

	// ResourcePeerAttestation is the attested-caller gate's evidence
	// collection (pkg/attestation/peergate): a peer asks for a challenge
	// nonce and submits a TPM quote over it, bound to its own connection.
	// It acts only on the calling peer's own evidence. go-qrdb's canonical
	// registry has no permission family for it, so xkms owns the name and
	// declares its tenancy scope (pkg/apimodule/module_scopes.go).
	ResourcePeerAttestation = "peer_attestation"

	// ResourceTrustRoots is the platform's purpose-classified trust-root
	// store (pkg/attestation/truststore): listing and reading the roots,
	// importing them, quarantining one and removing one. The store is
	// process-wide, so every member is cross-scoped: only a system-tenant
	// identity may exercise it.
	ResourceTrustRoots = "trust_roots"

	// ResourceCryptoPolicy is the operator and tenant crypto policies
	// (pkg/cryptoagility/policystore): reading one (get) and writing one
	// (update). A tenant reads the operator policy and reads and writes its
	// own; only a system-tenant identity writes the operator policy.
	ResourceCryptoPolicy = "crypto_policy"

	// ResourceAttestationEndorsements is the attestation Verifier's
	// trust anchors (pkg/attestation/appraisal): storing, listing and
	// removing the attestation-key roots and reference-value signers of
	// the caller's tenant.
	ResourceAttestationEndorsements = "attestation_endorsements"

	// ResourceAttestationReferenceValues is the attestation Verifier's
	// reference values (pkg/attestation/appraisal): storing a signed CoRIM,
	// reading, listing and removing the caller's tenant's baselines.
	ResourceAttestationReferenceValues = "attestation_reference_values"

	// ResourceAttestationVerifier is the attestation Verifier's appraisal
	// verb (pkg/attestation/appraisal): appraising a TPM quote against the
	// caller's tenant's endorsements and reference values.
	ResourceAttestationVerifier = "attestation_verifier"

	// ResourceAttestationSigningKeys is the attestation Verifier's
	// per-repository signing-key bindings (pkg/attestation/appraisal):
	// naming the key that signs one of the caller's tenant's repositories in
	// place of the tenant release key, reading, listing and resolving them.
	// Changing a binding is attestation_signing_keys:bind (ActionBind).
	ResourceAttestationSigningKeys = "attestation_signing_keys"

	// ResourceTransparencyLog is a tenant's transparency logs (pkg/xkms
	// servicer_tlog.go): transparency_log:get reads heads and proofs, and each
	// entry kind a caller may append has an action of its own. qrdb does not
	// know the name; xkms owns it and declares its scope
	// (pkg/apimodule/module_scopes.go).
	ResourceTransparencyLog = "transparency_log"

	// ResourceTrust is the platform trust plane's write verbs that act
	// outside the trust-root store: publishing the CA's DANE TLSA records to
	// DNS (pkg/trust/dane Publisher.PublishDANE, trust:publish_dane) and
	// importing an issuer CA from a certificate's AIA caIssuers URL
	// (trust:auto_import_aia). No go-xkms transport serves either verb; the
	// consumer that does (go-quicbaas) gates it with these names, so xkms
	// declares and registers them (pkg/apimodule/module_grants.go). Both act
	// on process-wide state, so they are cross-scoped like trust_roots.
	ResourceTrust = "trust"

	// ResourceDevice is the paired-device registry (pkg/devicereg) and its
	// sharing. One permission family governs pairing, revoking, sharing and
	// syncing a paired device. go-qrdb (v0.58.7-alpha) declares the family's
	// ScopeSelf scope; xkms registers the names and declares their duty
	// (pkg/apimodule/module_grants.go).
	ResourceDevice = "device"

	// ResourceAudit is go-qrdb's audit family (audit:read). The ACME admin
	// audit route gates on qrdbsdk.PermissionAuditRead; the name stays
	// exported for callers outside this module.
	ResourceAudit = "audit"

	// ACME administration resources. RFC 8555 registration objects are
	// neither certificates (certs:*) nor platform users (users:*); qrdb
	// models each object family as its own resource so a deployment can mint
	// a narrow role that holds, for example, only acme_eab:create.
	ResourceACMEAccounts = "acme_accounts"
	ResourceACMEOrders   = "acme_orders"
	ResourceACMEEAB      = "acme_eab"

	// ResourceACMEEndorsements is the endorse-01 admin approval
	// (pkg/acme/admin ApproveTenantEndorsement, go-xkms#2616): approving the
	// endorsement request a device shows in its QR code, or accepting a
	// bootstrapped node's EK trust-on-first-use, so the tenant's CA issues
	// that EK a certificate naming the approving admin. Who may endorse is
	// acme_endorsements:approve (ActionApprove), apart from acme_eab:create:
	// minting an account binding is not endorsing a device. Who may change
	// a tenant's WaiveEndorseEvidence setting is
	// acme_endorsements:waive_evidence (ActionWaiveEvidence), apart from
	// tenants:update, which changes the other tenant settings. go-qrdb's
	// canonical registry has no endorse permission, so xkms owns the name,
	// registers it in go-qrdb's registry and declares its tenancy scope
	// (pkg/apimodule/module_scopes.go); qrdbsdk.Authorizer checks it.
	ResourceACMEEndorsements = "acme_endorsements"

	// ResourceCA is certificate-authority hierarchy lifecycle: creating a
	// root or intermediate CA, reading and listing the hierarchy, changing a
	// CA's status, and selecting the default issuing CA. It is deliberately
	// distinct from certs:*, which is *leaf* certificate lifecycle —
	// holding certs:issue must not imply authority to mint a signing CA.
	ResourceCA = "ca"

	// ResourceBackup is whole-node backup and restore: capturing shard
	// snapshots of the embedded go-qrdb node's replicated state, listing and
	// inspecting them, verifying their integrity, and restoring from one.
	// Mirrors go-qrdb's canonical permission.Backup* family verbatim
	// (pkg/permission/constants.go), which is ScopeSelf — a tenant's grant
	// reaches only its own tenant's backups — so this resource carries no
	// local xkms scoping declaration (pkg/apimodule/module_scopes.go).
	ResourceBackup = "backup"

	// Generic verbs the xkms-owned resources pair with (ca:create,
	// tpm_policy:get, trust_roots:import, attestation_signing_keys:sign, ...).
	// The go-qrdb families' own actions — keys:encrypt, keys:wrap,
	// keys:derive, keys:export, passwords:write, passwords:generate,
	// passwords:lock/unlock, certs:issue/enroll, piv:use, users:enable — are
	// not declared here: their gates name the qrdbsdk.Permission* constant.
	ActionSign   = "sign"
	ActionVerify = "verify"
	ActionCreate = "create"
	ActionRotate = "rotate"
	ActionDelete = "delete"
	ActionList   = "list"
	ActionGet    = "get"
	ActionImport = "import"
	ActionRevoke = "revoke"

	// Shared read/update actions.
	ActionRead   = "read"
	ActionUpdate = "update"

	// Tenant plan-management actions. Mirror qrdb
	// permission.TenantsSetEntitlements and permission.TenantsSetQuotas: a
	// tenant's entitlements and quotas decide what it may consume, so they are
	// gated separately from tenants:update (display metadata) and are never
	// implied by it.
	ActionSetEntitlements = "set_entitlements"
	ActionSetQuotas       = "set_quotas"

	// ActionSetTPMMode changes a tenant's TPM mode (none, shared, vtpm) and
	// starts or stops its vTPM (tenants:set_tpm_mode). The physical TPM
	// belongs to the system tenant, so it is a cross-tenant permission that
	// xkms owns and declares (pkg/apimodule/module_scopes.go); qrdb does not
	// know it.
	ActionSetTPMMode = "set_tpm_mode"

	// ActionDisable deactivates a registration (acme_accounts:disable).
	ActionDisable = "disable"

	// ActionStatus mirrors go-qrdb's AdminStatus permission (admin:status)
	// verbatim; the ACME admin status route gates on
	// qrdbsdk.PermissionAdminStatus.
	ActionStatus = "status"

	// ActionRestore overwrites live state from a backup (backup:restore). It
	// is the most destructive backup action, so qrdb grants it separately
	// from backup:create/backup:read. Mirrors go-qrdb permission.BackupRestore
	// verbatim.
	ActionRestore = "restore"

	// Trust write actions (ResourceTrust). ActionPublishDANE writes the CA's
	// DANE TLSA records (RFC 6698) to the configured DNS provider;
	// ActionAutoImportAIA fetches an issuer CA from an AIA caIssuers URL
	// (RFC 5280 §4.2.2.1) and adds it to the trust pool. Neither is implied
	// by trust_roots:import, which takes a root the caller supplies.
	ActionPublishDANE   = "publish_dane"
	ActionAutoImportAIA = "auto_import_aia"

	// Device actions (ResourceDevice), with ActionRevoke. ActionPair adds a
	// device record; ActionShare grants another identity use of a paired
	// device; ActionSync distributes the device record and its policy.
	ActionPair  = "pair"
	ActionShare = "share"
	ActionSync  = "sync"

	// ActionApprove records the caller's approval of a request another party
	// made: acme_endorsements:approve is an admin's endorsement of the device
	// whose endorse-01 request it approves (ResourceACMEEndorsements).
	ActionApprove = "approve"

	// ActionWaiveEvidence changes whether a tenant's endorse-01 accepts an
	// answer without hardware evidence (acme_endorsements:waive_evidence,
	// ResourceACMEEndorsements).
	ActionWaiveEvidence = "waive_evidence"

	// ActionToken reads a credential's current access token
	// (oidc_credentials:token). It is the secret-bearing read, distinct
	// from oidc_credentials:get, which returns metadata only.
	ActionToken = "token"

	// ActionBind changes which key signs a repository: setting or removing a
	// per-repository signing-key binding (attestation_signing_keys:bind,
	// go-xkms#1697). A binding redirects every image and CoRIM verification
	// of the repository to another key, so it is a privilege of its own,
	// apart from reading the bindings. qrdb does not know the name; xkms owns
	// it and declares its scope (pkg/apimodule/module_scopes.go).
	ActionBind = "bind"

	// The transparency_log append actions, one per entry kind, so that a
	// caller that logs its own events cannot log or revoke a manifest.
	ActionAppendExternal            = "append_external"
	ActionAppendManifestHead        = "append_manifest_head"
	ActionRevokeManifestHead        = "revoke_manifest_head"
	ActionAppendManifestDeclaration = "append_manifest_declaration"
	ActionRevokeManifestDeclaration = "revoke_manifest_declaration"
	ActionAppendRegistryRevision    = "append_registry_revision"

	// ActionCapabilities is the xkms-owned admin:capabilities: algorithm and
	// API discovery on the ACME admin surface. go-qrdb's admin family has no
	// such permission, so xkms declares it; admin:status, which go-qrdb does
	// own, is gated on qrdbsdk.PermissionAdminStatus.
	ActionCapabilities = "capabilities"

	// Barrier / seal lifecycle actions.
	ActionBootstrap        = "bootstrap"
	ActionSeal             = "seal"
	ActionUnseal           = "unseal"
	ActionRekey            = "rekey"
	ActionRotateRootKey    = "rotate_root_key"
	ActionGenerateRecovery = "generate_recovery"
	ActionRecoverWithKeys  = "recover_with_keys"
	ActionInitializeShamir = "initialize_shamir"
	ActionUnsealShare      = "unseal-share"
	ActionEnableEncryption = "enable_encryption"

	// ActionInit is the one-shot provisioning of a resource that already
	// exists as a shell (tenant_barrier:init). Mirrors qrdb
	// permission.TenantBarrierInit. It is distinct from ActionCreate, which
	// brings the enclosing object into existence.
	ActionInit = "init"

	// Init ceremony actions.
	ActionClaimCert          = "claim_cert"
	ActionClaimShareBegin    = "claim_share_begin"
	ActionClaimShareComplete = "claim_share_complete"
	ActionSignCSR            = "sign_csr"

	// Custodian roster actions. Adding or removing a custodian changes who can
	// contribute an unseal share, so qrdb grants it separately from the
	// ceremony's read surface (ceremony:status). Mirrors qrdb
	// permission.CeremonyEnrollCustodian / permission.CeremonyRevokeCustodian.
	ActionEnrollCustodian = "enroll_custodian"
	ActionRevokeCustodian = "revoke_custodian"

	// Credential submission actions. ActionSubmit also submits attestation
	// evidence (peer_attestation:submit).
	ActionSubmit   = "submit"
	ActionStrategy = "strategy"

	// ActionChallenge issues a single-use challenge nonce the caller must
	// answer (peer_attestation:challenge).
	ActionChallenge = "challenge"
)

const (
	// ResourceACMEDeviceConfigurations is the device configurations a tenant
	// pre-defines for enroll-01 (pkg/acme/deviceconfig, go-xkms#2615): the
	// device's MAC, its EK (public key or SHA-256) and the template it
	// downloads once enroll-01 has matched its EK and MAC. Who may define or
	// delete one is the configure-devices permission,
	// acme_device_configurations:configure (ActionConfigure). go-qrdb
	// (v0.58.7-alpha) has no such permission, so xkms owns the name, registers
	// it in go-qrdb's registry and declares its tenancy scope
	// (pkg/apimodule/module_scopes.go); qrdbsdk.Authorizer checks it.
	ResourceACMEDeviceConfigurations = "acme_device_configurations"

	// ActionConfigure defines or deletes a device's configuration
	// (acme_device_configurations:configure).
	ActionConfigure = "configure"
)
