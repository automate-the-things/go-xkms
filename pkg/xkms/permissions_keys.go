package xkms

import qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

// PermissionKeysUpdate ("keys:update") updates a stored key-adjacent record
// in place: the PKCS#11 state compare-and-swap, the seal store and
// platform-secret reseal. go-qrdb's keys family has no update action, so
// xkms owns this permission: the transports gate on it and pkg/apimodule
// registers it as a module permission. Every other keys:* gate names
// go-qrdb's own qrdbsdk.PermissionKeys* constant.
const PermissionKeysUpdate = qrdbsdk.Permission("keys:update")

// PermissionKeysMigrate ("keys:migrate") plans the move of the caller's
// tenant's keys to another backend and reads those plans (PlanKeyMigration,
// GetKeyMigration, ListKeyMigrations). XKMSService checks it itself.
const PermissionKeysMigrate = qrdbsdk.Permission("keys:migrate")

// The KeystoreService RPCs below have no go-qrdb keys:* verb of their own and
// no authorize call in their handler: the unified server's reflection
// interceptor enforces the (qrdb.v1.permission) option each one carries. Each
// RPC holds its own permission in the keys family, so granting one of them
// (enrolling a WebAuthn credential, redeeming an invitation, reading the
// health report) never grants a key operation, and a role that holds
// keys:create, keys:get, keys:verify, keys:derive or keys:delete reaches none
// of them. pkg/apimodule registers, scopes and grants them to Admin with
// every other module permission (Owner holds them through registration); no
// other built-in role holds them by default.
const (
	// PermissionKeysHealth ("keys:health") reads the KeystoreService health report (Health).
	PermissionKeysHealth = qrdbsdk.Permission("keys:health")
	// PermissionKeysAlgorithms ("keys:algorithms") lists the algorithms the backends support (Algorithms).
	PermissionKeysAlgorithms = qrdbsdk.Permission("keys:algorithms")
	// PermissionKeysDeriveECDHSecure ("keys:derive_ecdh_secure") runs the secure ECDH session derivation (DeriveKeyECDHSecure).
	PermissionKeysDeriveECDHSecure = qrdbsdk.Permission("keys:derive_ecdh_secure")
	// PermissionKeysUseResident ("keys:use_resident") uses a resident key (UseResidentKey).
	PermissionKeysUseResident = qrdbsdk.Permission("keys:use_resident")
	// PermissionKeysDestroyResident ("keys:destroy_resident") destroys a resident key (DestroyResidentKey).
	PermissionKeysDestroyResident = qrdbsdk.Permission("keys:destroy_resident")
	// PermissionKeysGenerateEphemeralECDH ("keys:generate_ephemeral_ecdh") generates an ephemeral ECDH key pair (GenerateEphemeralECDH).
	PermissionKeysGenerateEphemeralECDH = qrdbsdk.Permission("keys:generate_ephemeral_ecdh")
	// PermissionKeysWebAuthnBeginRegistration ("keys:webauthn_begin_registration") starts a WebAuthn registration ceremony (BeginRegistration).
	PermissionKeysWebAuthnBeginRegistration = qrdbsdk.Permission("keys:webauthn_begin_registration")
	// PermissionKeysWebAuthnFinishRegistration ("keys:webauthn_finish_registration") completes a WebAuthn registration ceremony (FinishRegistration).
	PermissionKeysWebAuthnFinishRegistration = qrdbsdk.Permission("keys:webauthn_finish_registration")
	// PermissionKeysWebAuthnBeginAuthentication ("keys:webauthn_begin_authentication") starts a WebAuthn authentication ceremony (BeginAuthentication).
	PermissionKeysWebAuthnBeginAuthentication = qrdbsdk.Permission("keys:webauthn_begin_authentication")
	// PermissionKeysWebAuthnFinishAuthentication ("keys:webauthn_finish_authentication") completes a WebAuthn authentication ceremony (FinishAuthentication).
	PermissionKeysWebAuthnFinishAuthentication = qrdbsdk.Permission("keys:webauthn_finish_authentication")
	// PermissionKeysInviteGet ("keys:invite_get") reads an invitation (GetInvite).
	PermissionKeysInviteGet = qrdbsdk.Permission("keys:invite_get")
	// PermissionKeysInviteBeginRegistration ("keys:invite_begin_registration") starts an invitation's WebAuthn registration (BeginInviteRegistration).
	PermissionKeysInviteBeginRegistration = qrdbsdk.Permission("keys:invite_begin_registration")
	// PermissionKeysInviteFinishRegistration ("keys:invite_finish_registration") completes an invitation's WebAuthn registration (FinishInviteRegistration).
	PermissionKeysInviteFinishRegistration = qrdbsdk.Permission("keys:invite_finish_registration")
	// PermissionKeysInviteActivatePIV ("keys:invite_activate_piv") activates an invitation with a PIV credential (ActivateInvitePIV).
	PermissionKeysInviteActivatePIV = qrdbsdk.Permission("keys:invite_activate_piv")
)
