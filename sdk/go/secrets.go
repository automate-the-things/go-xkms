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

package xkms

import (
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbsecure "github.com/jeremyhahn/go-qrdb/sdk/go/secure"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// The secrets service (row platform-secrets), re-exported from go-qrdb: a
// secret is a record of go-qrdb's credential store, and every name below is
// an alias of go-qrdb's. go-qrdb calls the record a credential; the prefix
// Secrets keeps it apart from the WebAuthn, OIDC and backend credentials of
// go-xkms. The store is the one of the caller's tenant, chosen from the
// identity in the context: no request names a tenant. go-qrdb checks its own
// credentials:* permissions on every call.

// SecretsClient stores, reads, lists, rotates and deletes the caller's
// secrets. A host gets it from HostNode.Secrets.
type SecretsClient = qrdbtransport.CredentialClient

// SecretsLifecycleClient carries the lifecycle verbs: soft delete, undelete,
// destroy of versions, metadata and describe.
type SecretsLifecycleClient = qrdbtransport.CredentialLifecycleClient

// SecretsServicer is the service behind SecretsClient, as a go-qrdb node
// composes it.
type SecretsServicer = qrdbsdk.ServiceCredentialServicer

// SecretsLifecycleServicer is the service behind SecretsLifecycleClient.
type SecretsLifecycleServicer = qrdbsdk.CredentialLifecycleServicer

// SecretsBuffer holds a secret's value in protected memory. The caller that
// receives one owns it and must call Destroy on every path.
type SecretsBuffer = qrdbsecure.Buffer

// Requests and answers of SecretsClient.
type (
	// SecretsSubmitRequest submits a value under the manual strategy.
	SecretsSubmitRequest = qrdbtransport.CredentialSubmitRequest
	// SecretsStrategyResponse names the strategy of the caller's store.
	SecretsStrategyResponse = qrdbtransport.CredentialStrategyResponse
	// SecretsListRequest asks for the names of the caller's secrets.
	SecretsListRequest = qrdbtransport.CredentialListRequest
	// SecretsListResponse carries names and no value.
	SecretsListResponse = qrdbtransport.CredentialListResponse
	// SecretsRotateRequest replaces the current value; the one before stays
	// readable for the grace period.
	SecretsRotateRequest = qrdbtransport.CredentialRotateRequest
	// SecretsRotateResponse carries the two version numbers of a rotation.
	SecretsRotateResponse = qrdbtransport.CredentialRotateResponse
	// SecretsSetRotationPolicyRequest sets a secret's rotation schedule.
	SecretsSetRotationPolicyRequest = qrdbtransport.CredentialSetRotationPolicyRequest
	// SecretsRotationPolicyResponse is a secret's rotation schedule.
	SecretsRotationPolicyResponse = qrdbtransport.CredentialRotationPolicyResponse
	// SecretsRetrieveVersionRequest reads one version; 0 is the current one.
	SecretsRetrieveVersionRequest = qrdbtransport.CredentialRetrieveVersionRequest
	// SecretsListVersionsRequest asks for a secret's version history.
	SecretsListVersionsRequest = qrdbtransport.CredentialListVersionsRequest
	// SecretsListVersionsResponse is the version history, without values.
	SecretsListVersionsResponse = qrdbtransport.CredentialListVersionsResponse
	// SecretsVersionInfo is one entry of SecretsListVersionsResponse.
	SecretsVersionInfo = qrdbtransport.CredentialVersionInfo
	// SecretsGCRequest removes versions whose grace period has passed.
	SecretsGCRequest = qrdbtransport.CredentialGCRequest
	// SecretsGCResponse carries the number of versions removed.
	SecretsGCResponse = qrdbtransport.CredentialGCResponse
	// SecretsMigrationConflict names a secret whose node-local copy differs
	// from the replicated record, and the parts that differ.
	SecretsMigrationConflict = qrdbtransport.CredentialMigrationConflict
	// SecretsMigrationConflictsResponse lists the serving node's conflicts.
	SecretsMigrationConflictsResponse = qrdbtransport.CredentialMigrationConflictsResponse
	// SecretsResolveMigrationConflictRequest settles one conflict.
	SecretsResolveMigrationConflictRequest = qrdbtransport.CredentialResolveMigrationConflictRequest
)

// Requests and answers of SecretsLifecycleClient.
type (
	// SecretsSoftDeleteRequest marks a secret deleted and keeps its versions.
	SecretsSoftDeleteRequest = qrdbtransport.CredentialSoftDeleteRequest
	// SecretsUndeleteRequest makes a soft-deleted secret live again.
	SecretsUndeleteRequest = qrdbtransport.CredentialUndeleteRequest
	// SecretsDestroyVersionsRequest wipes the named versions, or every
	// version when it names none.
	SecretsDestroyVersionsRequest = qrdbtransport.CredentialDestroyVersionsRequest
	// SecretsSetMetadataRequest replaces a secret's metadata.
	SecretsSetMetadataRequest = qrdbtransport.CredentialSetMetadataRequest
	// SecretsDescribeRequest asks for a secret's state.
	SecretsDescribeRequest = qrdbtransport.CredentialDescribeRequest
	// SecretsDescribeResponse is a secret's state, without its value.
	SecretsDescribeResponse = qrdbtransport.CredentialDescribeResponse
)

// Arguments and results of SecretsServicer and SecretsLifecycleServicer.
type (
	// SecretsRotateOptions carries a rotation's new value and grace period.
	SecretsRotateOptions = qrdbsdk.RotateOptions
	// SecretsRotateResult carries the two version numbers of a rotation.
	SecretsRotateResult = qrdbsdk.RotateResult
	// SecretsVersion describes one version of a secret.
	SecretsVersion = qrdbsdk.CredentialVersion
	// SecretsCustodyClass names who can read a version's value at rest.
	SecretsCustodyClass = qrdbsdk.CredentialCustodyClass
	// SecretsRotationPolicy is a secret's rotation schedule.
	SecretsRotationPolicy = qrdbsdk.RotationPolicy
	// SecretsRotationPolicyStatus is the schedule with its next rotation.
	SecretsRotationPolicyStatus = qrdbsdk.CredentialRotationPolicyStatus
	// SecretsInfo is a secret's state, without its value.
	SecretsInfo = qrdbsdk.CredentialInfo
	// SecretsMigrationResolution settles a migration conflict.
	SecretsMigrationResolution = qrdbsdk.MigrationResolution
	// SecretsMigrationConflictError names a secret whose node-local copy
	// differs from the replicated record.
	SecretsMigrationConflictError = qrdbsdk.CredentialMigrationConflictError
)

const (
	// SecretsStrategyManual keeps no value: an operator submits each one.
	SecretsStrategyManual = qrdbsdk.CredentialStrategyManual
	// SecretsStrategyBarrier keeps the values under the store's barrier.
	SecretsStrategyBarrier = qrdbsdk.CredentialStrategyBarrier

	// SecretsMigrationImport takes the node-local value as a new version.
	SecretsMigrationImport = qrdbsdk.MigrationImport
	// SecretsMigrationDiscard keeps the replicated record.
	SecretsMigrationDiscard = qrdbsdk.MigrationDiscard

	// SecretsCustodyPlatform marks a value the platform's own keys protect.
	SecretsCustodyPlatform = qrdbsdk.CredentialCustodyPlatform
	// SecretsCustodyProviderEnvelope marks a value an outside provider
	// stores and cannot read.
	SecretsCustodyProviderEnvelope = qrdbsdk.CredentialCustodyProviderEnvelope
	// SecretsCustodyProviderPlaintext marks a value an outside provider can
	// read.
	SecretsCustodyProviderPlaintext = qrdbsdk.CredentialCustodyProviderPlaintext
)

// Errors of the secrets service.
var (
	// ErrSecretsNotFound is SecretsServicer's answer for a name that holds
	// no secret. SecretsClient answers with *SecretsKeyNotFoundError, which
	// does not match it.
	ErrSecretsNotFound = qrdbsdk.ErrCredentialNotFound
	// ErrSecretsVersionNotFound is SecretsServicer's answer for a version
	// that was never written.
	ErrSecretsVersionNotFound = qrdbsdk.ErrVersionNotFound
	// ErrSecretsVersionExpired is SecretsServicer's answer for a version
	// whose grace period has passed.
	ErrSecretsVersionExpired = qrdbsdk.ErrVersionExpired
	// ErrSecretsVersionDestroyed refuses a read of a destroyed version.
	ErrSecretsVersionDestroyed = qrdbsdk.ErrVersionDestroyed
	// ErrSecretsDeleted refuses a read of a soft-deleted secret.
	ErrSecretsDeleted = qrdbsdk.ErrCredentialDeleted
	// ErrSecretsEmptyName refuses a call without a name.
	ErrSecretsEmptyName = qrdbsdk.ErrEmptyCredentialName
	// ErrSecretsEmptyValue refuses a write without a value.
	ErrSecretsEmptyValue = qrdbsdk.ErrEmptyCredentialValue
	// ErrSecretsInvalidGracePeriod refuses a negative grace period.
	ErrSecretsInvalidGracePeriod = qrdbsdk.ErrInvalidGracePeriod
	// ErrSecretsInvalidMetadata refuses metadata over the limits.
	ErrSecretsInvalidMetadata = qrdbsdk.ErrInvalidMetadata
	// ErrSecretsEnumerationNotSupported is the answer of a store that cannot
	// list its names.
	ErrSecretsEnumerationNotSupported = qrdbsdk.ErrEnumerationNotSupported
	// ErrSecretsKeyWrapStrategyMismatch reports a data key wrapped by
	// another strategy than the configured one.
	ErrSecretsKeyWrapStrategyMismatch = qrdbsdk.ErrKeyWrapStrategyMismatch
	// ErrSecretsDataKeyMissing reports sealed values without a data key.
	ErrSecretsDataKeyMissing = qrdbsdk.ErrDataKeyMissing
	// ErrSecretsSealedValueCorrupt reports a sealed value that does not open.
	ErrSecretsSealedValueCorrupt = qrdbsdk.ErrSealedValueCorrupt
	// ErrSecretsAuthorizationDenied refuses a caller without the credentials:*
	// permission of the call. errors.Is matches it in process; a client of
	// OpenSecrets gets the server's own text in a request error.
	ErrSecretsAuthorizationDenied = qrdbtransport.ErrAuthorizationDenied
)

// Typed errors of SecretsClient and SecretsLifecycleClient.
type (
	// SecretsKeyNotFoundError is SecretsClient's answer for a name or a
	// version that does not exist.
	SecretsKeyNotFoundError = qrdbtransport.KeyNotFoundError
	// SecretsBarrierSealedError is the answer of a node that is sealed.
	SecretsBarrierSealedError = qrdbtransport.BarrierSealedError
	// SecretsCapabilityUnsupportedError is the answer of a node or a
	// transport that does not carry the call.
	SecretsCapabilityUnsupportedError = qrdbtransport.CapabilityUnsupportedError
)
