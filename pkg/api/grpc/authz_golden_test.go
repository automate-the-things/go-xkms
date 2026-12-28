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

package grpc

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/authzscan"
)

// authzSeams are the authorization gates this package exposes.
//
//   - (*Service).authorize(ctx, resource, action, resourceID)
//   - (*Service).authorizePermission(ctx, qrdbsdk.Permission*, resourceID)
var authzSeams = []authzscan.Seam{
	{Method: "authorize", Args: 4, ResourceArg: 1, ActionArg: 2},
	{Method: "authorizePermission", Args: 3, ResourceArg: 1, Permission: true},
}

// goldenRPCPermissions is the complete, literal resource:action pair every
// authorized gRPC RPC requires, keyed by the method that holds the gate.
//
// The strings are spelled out here rather than built from the
// auth.Resource*/auth.Action* constants on purpose: this table is the wire
// contract go-qrdb decides against, so it must fail if a constant is retyped,
// repointed, or swapped for a different one. It is the gRPC counterpart of
// pkg/api/mcp's goldenMethodPermissions and pins the same vocabulary.
var goldenRPCPermissions = map[string]string{
	"AttestKey":             "keys:get",
	"BindUserCert":          "users:update",
	"BootstrapListenerKeys": "bootstrap:read",
	"CanSeal":               "keys:get",
	"CertExists":            "certs:read",
	"ChangeSOPIN":           "pin:write",
	"ChangeUserPIN":         "pin:write",
	"CopyKey":               "keys:create",
	"CreateTenant":          "tenants:create",
	"CreateUser":            "users:create",
	"Decrypt":               "keys:decrypt",
	"DeleteCert":            "certs:revoke",
	"DeleteKey":             "keys:delete",
	"DeletePIVCertificate":  "piv:delete",
	"DeleteTenant":          "tenants:delete",
	"DeleteUser":            "users:delete",
	"DeriveKey":             "keys:derive",
	"DeriveKeyECDH":         "keys:derive",
	"Encrypt":               "keys:encrypt",
	"EncryptAsym":           "keys:encrypt",

	// Crypto utility operations
	"Rewrap":                   "keys:decrypt",
	"EncryptBatch":             "keys:encrypt",
	"DecryptBatch":             "keys:decrypt",
	"GenerateDataKey":          "keys:encrypt",
	"GenerateWrappedDataKey":   "keys:encrypt",
	"GenerateHMAC":             "keys:sign",
	"VerifyHMAC":               "keys:verify",
	"GenerateRandom":           "keys:verify",
	"Hash":                     "keys:verify",
	"GetPublicKey":             "keys:get",
	"RevokeKey":                "keys:delete",
	"UpdateKeyStatus":          "keys:rotate",
	"ScheduleKeyDeletion":      "keys:delete",
	"CancelKeyDeletion":        "keys:delete",
	"GetKeyMetadata":           "keys:get",
	"UpdateKeyMetadata":        "keys:rotate",
	"SetKeyPolicy":             "keys:rotate",
	"GetKeyPolicy":             "keys:get",
	"DeleteKeyPolicy":          "keys:delete",
	"SetKeyRotationPolicy":     "keys:rotate",
	"GetKeyRotationPolicy":     "keys:get",
	"DeleteKeyRotationPolicy":  "keys:delete",
	"GetSupportedAlgorithms":   "keys:list",
	"BackendStatus":            "backends:read",
	"BackendTest":              "backends:read",
	"SetKeySafety":             "keys:rotate",
	"ClearKeySafety":           "keys:rotate",
	"SafetyCheck":              "keys:get",
	"SafetyReport":             "keys:get",
	"EnrollDevice":             "certs:issue",
	"CompleteDeviceEnrollment": "certs:issue",
	"ExportKey":                "keys:export",
	"ExportKeyMaterial":        "keys:export",
	"ExportPIVCertificate":     "piv:read",
	"FrostAggregate":           "keys:sign",
	"FrostDeleteKey":           "keys:delete",
	"FrostGenerateKey":         "keys:create",
	"FrostGenerateNonces":      "keys:sign",
	"FrostGetKey":              "keys:get",
	"FrostImportKey":           "keys:import",
	"FrostListKeys":            "keys:list",
	"FrostSignRound":           "keys:sign",
	"FrostVerify":              "keys:verify",
	"GenerateCRL":              "certs:read",
	"GenerateKey":              "keys:create",
	"GeneratePIVCSR":           "piv:use",
	"GeneratePIVKey":           "piv:write",
	"GetBackendInfo":           "backends:read",
	"GetCABundle":              "certs:read",
	"GetCACertificate":         "certs:read",
	"GetCert":                  "certs:read",
	"GetCertChain":             "certs:read",
	// The credential strategy status (#2262), the same credentials:strategy
	// pair REST's GET /api/v1/credentials/strategy route carries.
	"GetCredentialStrategy": "credentials:strategy",
	"GetImportParameters":   "keys:import",
	"GetKey":                "keys:get",
	"GetLockoutStatus":      "pin:read",
	"GetPIVCertificate":     "piv:read",
	"GetTLSCertificate":     "certs:read",
	"GetTenant":             "tenants:read",
	"GetUser":               "users:read",
	"ImportIssuedCA":        "certs:issue",
	"ImportKey":             "keys:import",
	"ImportPIVCertificate":  "piv:write",
	"IsRevoked":             "certs:read",
	// The proto keeps IssueAKCertificate's permission option, so the wire
	// contract keeps its row; the Service no longer implements the RPC (see
	// disabledRPCs).
	"IssueAKCertificate":         "certs:issue",
	"IssueCertificate":           "certs:issue",
	"IssueEKCertificate":         "certs:issue",
	"IssueLAKCertificate":        "certs:issue",
	"ListBackends":               "backends:list",
	"ListCerts":                  "certs:list",
	"ListKeys":                   "keys:list",
	"ListPIVSlots":               "piv:read",
	"ListTenants":                "tenants:list",
	"ListUserCredentials":        "users:read",
	"ListUsers":                  "users:list",
	"OfflineSigningRequests":     "certs:read",
	"PasswordAdd":                "passwords:write",
	"PasswordDelete":             "passwords:delete",
	"PasswordGenerate":           "passwords:generate",
	"PasswordGet":                "passwords:read",
	"PasswordList":               "passwords:read",
	"PasswordStoreLock":          "passwords:lock",
	"PasswordStoreSetAccessMode": "passwords:write",
	"PasswordStoreStatus":        "passwords:read",
	"PasswordStoreUnlock":        "passwords:unlock",
	"PasswordUpdate":             "passwords:write",
	"PasswordVaultEnroll":        "passwords:unlock",
	"PasswordVaultRecover":       "passwords:unlock",
	"PasswordVaultRemoveFactor":  "passwords:unlock",
	"PasswordVaultRotate":        "passwords:unlock",
	"PasswordVaultStatus":        "passwords:read",
	// TPM policy management (pkg/tpmpolicy) -- pkg/auth.ResourceTPMPolicy,
	// a resource family go-qrdb's canonical registry does not declare
	// upstream; xkms owns it and scopes it in
	// pkg/apimodule/module_scopes.go.
	"TPMPolicyCreate":          "tpm_policy:create",
	"TPMPolicyGet":             "tpm_policy:get",
	"TPMPolicyList":            "tpm_policy:list",
	"TPMPolicyUpdate":          "tpm_policy:update",
	"TPMPolicyRevoke":          "tpm_policy:revoke",
	"TPMPolicyVerify":          "tpm_policy:verify",
	"TPMPolicyDelete":          "tpm_policy:delete",
	"TPMPolicyObjects":         "tpm_policy:get",
	"TPMPolicySetAutoUnseal":   "tpm_policy:update",
	"TPMPolicySetDescription":  "tpm_policy:update",
	"TPMObjectPolicy":          "tpm_policy:get",
	"TPMPolicyRotateAuthority": "tpm_policy:rotate",
	// Server-side OIDC credentials (pkg/oidc/credential) --
	// pkg/auth.ResourceOIDCCredentials, an xkms-owned resource family. A
	// login change (import, refresh, device login) is an update; reading a
	// current access token is its own action, token.
	"OIDCCredentialCreate":         "oidc_credentials:create",
	"OIDCCredentialImport":         "oidc_credentials:update",
	"OIDCCredentialGet":            "oidc_credentials:get",
	"OIDCCredentialList":           "oidc_credentials:list",
	"OIDCCredentialDelete":         "oidc_credentials:delete",
	"OIDCCredentialRefresh":        "oidc_credentials:update",
	"OIDCCredentialGetAccessToken": "oidc_credentials:token",
	"OIDCCredentialDeviceStart":    "oidc_credentials:update",
	"OIDCCredentialDevicePoll":     "oidc_credentials:update",

	// Repository signing keys (go-xkms#1697) --
	// pkg/auth.ResourceAttestationSigningKeys, an xkms-owned resource family.
	// Changing a binding is bind; reading one or resolving a repository's
	// key is get.
	"SetSigningKeyBinding":    "attestation_signing_keys:bind",
	"GetSigningKeyBinding":    "attestation_signing_keys:get",
	"ListSigningKeyBindings":  "attestation_signing_keys:list",
	"DeleteSigningKeyBinding": "attestation_signing_keys:bind",
	"ResolveSigningKey":       "attestation_signing_keys:get",
	"SignReleaseCoRIM":        "attestation_signing_keys:sign",

	// The attestation Verifier's appraisal verbs (go-xkms#1660), the pairs
	// of their REST and MCP routes.
	"PutAttestationEndorsement":        "attestation_endorsements:create",
	"ListAttestationEndorsements":      "attestation_endorsements:list",
	"DeleteAttestationEndorsement":     "attestation_endorsements:delete",
	"PutAttestationReferenceValues":    "attestation_reference_values:create",
	"GetAttestationReferenceValues":    "attestation_reference_values:get",
	"ListAttestationReferenceValues":   "attestation_reference_values:list",
	"DeleteAttestationReferenceValues": "attestation_reference_values:delete",
	"AppraiseAttestationQuote":         "attestation_verifier:verify",

	// The transparency log verbs. The append's gate admits a reader of the
	// log; the service requires the permission of the entry's kind.
	"TransparencyLogAppend":           "transparency_log:get",
	"TransparencyLogHead":             "transparency_log:get",
	"TransparencyLogInclusionProof":   "transparency_log:get",
	"TransparencyLogConsistencyProof": "transparency_log:get",

	"PeerAttestationChallenge": "peer_attestation:challenge",
	"SubmitPeerAttestation":    "peer_attestation:submit",
	// A tenant's TPM mode and vTPM (system scope only; tenants:set_tpm_mode
	// is a cross-tenant permission xkms declares).
	"GetTenantTPMMode": "tenants:read",
	"SetTenantTPMMode": "tenants:set_tpm_mode",
	"TenantVTPMStatus": "tenants:read",
	"TenantVTPMStart":  "tenants:set_tpm_mode",
	"TenantVTPMStop":   "tenants:set_tpm_mode",
	// The platform trust-root store (pkg/attestation/truststore) --
	// pkg/auth.ResourceTrustRoots, an xkms-owned, system-scope family.
	// Quarantine reclassifies a root, so it is an update.
	"TrustRootList":       "trust_roots:list",
	"TrustRootGet":        "trust_roots:get",
	"TrustRootImport":     "trust_roots:import",
	"TrustRootQuarantine": "trust_roots:update",
	"TrustRootRemove":     "trust_roots:delete",

	// pkg/auth.ResourceCryptoPolicy: the operator and tenant crypto policies.
	"CryptoPolicyGet": "crypto_policy:get",
	"CryptoPolicySet": "crypto_policy:update",
	// PKCS#11 remote-state RPCs persist a token's key/object state, so they
	// gate on the keys resource with the same per-verb CRUD actions REST's
	// /api/v1/pkcs11state/* routes carry (go-xkms#1249): create for the two
	// unconditional/conditional puts, update for the compare-and-swap,
	// delete for both the guarded and unguarded deletes, get/list for the
	// two reads.
	"PKCS11StateDelete":      "keys:delete",
	"PKCS11StateGet":         "keys:get",
	"PKCS11StateList":        "keys:list",
	"PKCS11StatePut":         "keys:create",
	"PKCS11StatePutIfAbsent": "keys:create",
	"PKCS11StateCAS":         "keys:update",
	"PKCS11StateCAD":         "keys:delete",
	// The platform-sealed store persists key-protection material sealed to
	// the host's hardware, so it gates on the same keys resource and the
	// same per-verb model as the PKCS#11 remote-state RPCs above: Put stores
	// a new value under a name (create, matching PKCS11StatePut), Reseal
	// re-wraps an existing value in place without changing it (update), and
	// Status reports store-wide state the same way Get reports one secret's.
	"SealStorePut":    "keys:create",
	"SealStoreGet":    "keys:get",
	"SealStoreDelete": "keys:delete",
	"SealStoreList":   "keys:list",
	"SealStoreReseal": "keys:update",
	"SealStoreStatus": "keys:get",
	// The audit chain records who did what to the rest of this API, so
	// reading it carries its own permission rather than riding on keys:* or
	// users:*. There is no emit gate because there is no emit RPC.
	// Whole-node backup/restore — service_backup.go (owner ruling
	// 2026-09-30, go-xkms#728). Mirrors go-qrdb's own backup:* permission
	// family verbatim; restore is gated separately because it overwrites
	// live shard state.
	"ResetLockout":             "pin:write",
	"RevokeCertificate":        "certs:revoke",
	"RotateKey":                "keys:rotate",
	"CreateOTAImageKey":        "keys:create",
	"RotateOTAImageKey":        "keys:rotate",
	"ExportOTAImagePublicKey":  "keys:get",
	"SignOTAImage":             "keys:sign",
	"PairDevice":               "device:pair",
	"RevokeDevice":             "device:revoke",
	"ShareDevice":              "device:share",
	"UnshareDevice":            "device:share",
	"SyncDevices":              "device:sync",
	"ListKeyVersions":          "keys:list",
	"EnableKeyVersion":         "keys:rotate",
	"DisableKeyVersion":        "keys:rotate",
	"RetireKeyVersion":         "keys:delete",
	"EnableAllKeyVersions":     "keys:rotate",
	"DisableAllKeyVersions":    "keys:rotate",
	"RotateScopeKeys":          "keys:rotate",
	"SaveCert":                 "certs:enroll",
	"SaveCertChain":            "certs:enroll",
	"Seal":                     "keys:encrypt",
	"SetSOPIN":                 "pin:write",
	"SetUserPIN":               "pin:write",
	"Sign":                     "keys:sign",
	"SignCSR":                  "certs:issue",
	"SignTCGCSR":               "certs:issue",
	"StorePIVCertificate":      "piv:write",
	"Unseal":                   "keys:decrypt",
	"UnwrapKey":                "keys:unwrap",
	"UnwrapKeyByID":            "keys:unwrap",
	"UpdateTenantEntitlements": "tenants:set_entitlements",
	"UpdateTenantQuotas":       "tenants:set_quotas",
	"Verify":                   "keys:verify",
	"VerifySOPIN":              "pin:read",
	"VerifyUserPIN":            "pin:read",
	"WrapKey":                  "keys:wrap",
	"WrapKeyByID":              "keys:wrap",
	"EnableUser":               "users:enable",
	"DisableUser":              "users:disable",
	"SSHAddAuthorizedKey":      "ssh:write",
	"SSHAddKnownHost":          "ssh:write",
	"SSHDeleteKey":             "ssh:delete",
	"SSHExportPublic":          "ssh:read",
	"SSHGenerateKey":           "ssh:write",
	"SSHGetKey":                "ssh:read",
	"SSHImportKey":             "ssh:write",
	"SSHListAuthorizedKeys":    "ssh:read",
	"SSHListKeys":              "ssh:read",
	"SSHListKnownHosts":        "ssh:read",
	"SSHRemoveAuthorizedKey":   "ssh:delete",
	"SSHRemoveKnownHost":       "ssh:delete",
	"SSHSign":                  "ssh:write",
}

// disabledRPCs names the wire-contract RPCs this package no longer implements:
// the proto still declares them with their permission option, but the
// Service leaves them to the embedded Unimplemented server, so they hold no
// authorization gate here.
var disabledRPCs = map[string]struct{}{
	// Disabled by owner ruling 2026: the standalone AK certificate command issues without TPM-residency proof (#3013).
	"IssueAKCertificate": {},
}

// interceptorOnlyRPCs are the KeystoreService RPCs whose permission is
// enforced only by the unified server's reflection interceptor from their
// (qrdb.v1.permission) option: the handler holds no authorize call (health
// and discovery, the secure-ECDH session RPCs, the WebAuthn ceremony and
// invitation redemption). go-qrdb refuses to start a module that leaves an
// RPC unannotated, so each one names its own xkms-owned permission in the
// keys family (pkg/xkms permissions_keys.go): none shares a permission with
// another RPC or with a go-qrdb keys:* verb.
var interceptorOnlyRPCs = map[string]string{
	"Health":                   "keys:health",
	"DeriveKeyECDHSecure":      "keys:derive_ecdh_secure",
	"UseResidentKey":           "keys:use_resident",
	"DestroyResidentKey":       "keys:destroy_resident",
	"GenerateEphemeralECDH":    "keys:generate_ephemeral_ecdh",
	"Algorithms":               "keys:algorithms",
	"BeginRegistration":        "keys:webauthn_begin_registration",
	"FinishRegistration":       "keys:webauthn_finish_registration",
	"BeginAuthentication":      "keys:webauthn_begin_authentication",
	"FinishAuthentication":     "keys:webauthn_finish_authentication",
	"GetInvite":                "keys:invite_get",
	"BeginInviteRegistration":  "keys:invite_begin_registration",
	"FinishInviteRegistration": "keys:invite_finish_registration",
	"ActivateInvitePIV":        "keys:invite_activate_piv",
}

// TestRPCPermissions_MatchWireContract pins the resource:action pair of EVERY
// authorized RPC against the literal wire contract. The scan reads this
// package's own source, so a gate that is added, removed, or repointed fails
// here. The check runs in both directions and asserts the count, so neither a
// changed pair nor an added or dropped gate can slip through.
func TestRPCPermissions_MatchWireContract(t *testing.T) {
	sites, err := authzscan.Scan(".", authzSeams)
	require.NoError(t, err, "scanning this package for authorization gates must succeed")

	gated := make(map[string]string, len(goldenRPCPermissions))
	for method, want := range goldenRPCPermissions {
		if _, disabled := disabledRPCs[method]; !disabled {
			gated[method] = want
		}
	}
	for method := range disabledRPCs {
		_, ok := goldenRPCPermissions[method]
		require.True(t, ok, "disabled RPC %q has no wire-contract entry", method)
	}

	require.Len(t, sites, len(gated),
		"an authorization gate was added to or removed from this package without updating the wire contract")

	found := make(map[string]string, len(sites))
	for _, site := range sites {
		_, dup := found[site.Key]
		require.False(t, dup, "duplicate gate key %q at %s", site.Key, site.Pos)
		_, disabled := disabledRPCs[site.Key]
		require.False(t, disabled, "disabled RPC %q holds an authorization gate at %s", site.Key, site.Pos)
		found[site.Key] = site.Pair()
	}

	for method, want := range gated {
		got, ok := found[method]
		require.True(t, ok, "method %q lost its authorization gate", method)
		assert.Equal(t, want, got, "method %q", method)
	}

	for method, got := range found {
		want, ok := gated[method]
		require.True(t, ok, "method %q gained an authorization gate without a wire-contract entry", method)
		assert.Equal(t, want, got, "method %q", method)
	}
}

// TestRPCPermissions_NoRawLiterals proves no gate in this package spells its
// resource or action as a string literal. authzscan.Scan returns a
// *authzscan.RawLiteralError the moment it sees one, so a successful scan is
// the proof. This is the regression guard: a literal that reappears here is a
// silent authorization change, because it stops matching the qrdb grant with
// no compile error.
func TestRPCPermissions_NoRawLiterals(t *testing.T) {
	sites, err := authzscan.Scan(".", authzSeams)
	require.NoError(t, err, "every gate must name a pkg/auth constant, never a string literal")
	require.NotEmpty(t, sites)
}

// TestRPCPermissions_UserGatesNameQRDBPermissions pins that every user RPC
// gates on a go-qrdb permission constant (qrdbsdk.PermissionUsers*) through
// authorizePermission, not a local pkg/auth resource:action pair, with the
// wire pairs of the contract unchanged.
func TestRPCPermissions_UserGatesNameQRDBPermissions(t *testing.T) {
	assertRPCsNameQRDBPermissions(t, "users", []string{
		"CreateUser", "ListUsers", "GetUser", "DeleteUser",
		"EnableUser", "DisableUser", "BindUserCert", "ListUserCredentials",
	})
}

// TestRPCPermissions_PasswordGatesNameQRDBPermissions requires every
// password and password-vault RPC to gate through authorizePermission on a
// go-qrdb qrdbsdk.PermissionPasswords* constant, with its wire pair
// unchanged.
func TestRPCPermissions_PasswordGatesNameQRDBPermissions(t *testing.T) {
	var rpcs []string
	for rpc, pair := range goldenRPCPermissions {
		if strings.HasPrefix(pair, "passwords:") {
			rpcs = append(rpcs, rpc)
		}
	}
	require.NotEmpty(t, rpcs)
	assertRPCsNameQRDBPermissions(t, "passwords", rpcs)
}

// assertRPCsNameQRDBPermissions scans the package for the authorizePermission
// seam, whose argument must be a qrdbsdk permission constant, and requires
// it to gate each named RPC on its wire-contract pair. Any other RPC whose
// pair is in the family must not escape the seam either.
func assertRPCsNameQRDBPermissions(t *testing.T, family string, rpcs []string) {
	t.Helper()
	seams := []authzscan.Seam{
		{Method: "authorizePermission", Args: 3, ResourceArg: 1, Permission: true},
	}
	sites, err := authzscan.Scan(".", seams)
	require.NoError(t, err, "scanning the %s RPCs for go-qrdb permission constants must succeed", family)

	got := make(map[string]string, len(sites))
	for _, site := range sites {
		if strings.HasPrefix(site.Pair(), family+":") {
			got[site.Key] = site.Pair()
		}
	}
	want := make(map[string]string, len(rpcs))
	for _, rpc := range rpcs {
		pair, ok := goldenRPCPermissions[rpc]
		require.True(t, ok, "wire contract has no entry for %s", rpc)
		want[rpc] = pair
	}
	assert.Equal(t, want, got, "the %s RPCs must name a qrdbsdk permission constant", family)
}

// TestRPCPermissions_PINAndPIVGatesNameQRDBPermissions pins the pin:* and
// piv:* RPCs to go-qrdb's own permissions (row #2610): scanning only the
// authorizePermission calls must find every pin:* and piv:* RPC with its
// wire-contract pair.
func TestRPCPermissions_PINAndPIVGatesNameQRDBPermissions(t *testing.T) {
	seams := []authzscan.Seam{
		{Method: "authorizePermission", Args: 3, ResourceArg: 1, Permission: true},
	}
	sites, err := authzscan.Scan(".", seams)
	require.NoError(t, err, "scanning the RPCs for go-qrdb permission constants must succeed")

	pinOrPIV := func(pair string) bool {
		return strings.HasPrefix(pair, "pin:") || strings.HasPrefix(pair, "piv:")
	}
	got := make(map[string]string, len(sites))
	for _, site := range sites {
		if pinOrPIV(site.Pair()) {
			got[site.Key] = site.Pair()
		}
	}
	want := make(map[string]string)
	for rpc, pair := range goldenRPCPermissions {
		if pinOrPIV(pair) {
			want[rpc] = pair
		}
	}
	require.NotEmpty(t, want)
	assert.Equal(t, want, got, "the pin:* and piv:* RPCs must name a qrdbsdk.PermissionPIN*/PermissionPIV* constant")
}

// TestRPCPermissions_SSHGatesNameQRDBPermissions pins the ssh:* RPC gates to
// go-qrdb's own PermissionSSH* constants through authorizePermission.
func TestRPCPermissions_SSHGatesNameQRDBPermissions(t *testing.T) {
	seams := []authzscan.Seam{
		{Method: "authorizePermission", Args: 3, ResourceArg: 1, Permission: true},
	}
	sites, err := authzscan.Scan(".", seams)
	require.NoError(t, err, "scanning the RPCs for go-qrdb permission constants must succeed")

	got := make(map[string]string, len(sites))
	for _, site := range sites {
		if strings.HasPrefix(site.Pair(), "ssh:") {
			got[site.Key] = site.Pair()
		}
	}
	want := make(map[string]string)
	for rpc, pair := range goldenRPCPermissions {
		if strings.HasPrefix(pair, "ssh:") {
			want[rpc] = pair
		}
	}
	require.NotEmpty(t, want)
	assert.Equal(t, want, got, "the ssh:* RPCs must name a qrdbsdk.PermissionSSH* constant")
}

// TestRPCPermissions_CertGatesNameQRDBPermissions requires every certs:* RPC
// (the certificate store and the CA, CA-bundle and TCG RPCs) to gate through
// authorizePermission on a go-qrdb qrdbsdk.PermissionCerts* constant, with
// its wire pair unchanged.
func TestRPCPermissions_CertGatesNameQRDBPermissions(t *testing.T) {
	var rpcs []string
	for rpc, pair := range goldenRPCPermissions {
		// A disabled RPC keeps its wire-contract row but has no Service
		// method, so no gate to scan (owner ruling 2026, #3013).
		if _, disabled := disabledRPCs[rpc]; disabled {
			continue
		}
		if strings.HasPrefix(pair, "certs:") {
			rpcs = append(rpcs, rpc)
		}
	}
	require.NotEmpty(t, rpcs)
	assertRPCsNameQRDBPermissions(t, "certs", rpcs)
}

// TestRPCPermissions_KeyGatesNameQRDBPermissions proves every keys:* RPC
// (key, version, crypto, FROST, OTA image key, seal store and PKCS#11 state)
// gates through authorizePermission with a whole permission: a
// qrdbsdk.PermissionKeys* constant, or xkms.PermissionKeysUpdate for the two
// keys:update RPCs go-qrdb's registry lacks.
func TestRPCPermissions_KeyGatesNameQRDBPermissions(t *testing.T) {
	var rpcs []string
	updates := 0
	for rpc, pair := range goldenRPCPermissions {
		if strings.HasPrefix(pair, "keys:") {
			rpcs = append(rpcs, rpc)
		}
		if pair == "keys:update" {
			updates++
		}
	}
	require.NotEmpty(t, rpcs)
	require.Equal(t, 2, updates, "the seal store reseal and PKCS#11 state CAS RPCs gate on keys:update")
	assertRPCsNameQRDBPermissions(t, "keys", rpcs)
}
