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
	pkgtransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// The transparency logs of the caller's tenant. Every Client carries the
// verbs: append an entry, read the signed head, and prove that an entry is in
// a tree (inclusion) or that one tree extends another (consistency). Open the
// head's Checkpoint with sdk/go/checkpoint before trusting its size and root.

// TransparencyLogService is the four verbs, called over a Client's transport.
type TransparencyLogService = pkgtransport.TransparencyLogService

// The requests and answers of the four verbs.
type (
	TransparencyLogAppendRequest            = transport.TransparencyLogAppendRequest
	TransparencyLogAppendResponse           = transport.TransparencyLogAppendResponse
	TransparencyLogHeadRequest              = transport.TransparencyLogHeadRequest
	TransparencyLogHeadResponse             = transport.TransparencyLogHeadResponse
	TransparencyLogInclusionProofRequest    = transport.TransparencyLogInclusionProofRequest
	TransparencyLogInclusionProofResponse   = transport.TransparencyLogInclusionProofResponse
	TransparencyLogConsistencyProofRequest  = transport.TransparencyLogConsistencyProofRequest
	TransparencyLogConsistencyProofResponse = transport.TransparencyLogConsistencyProofResponse
)

// TransparencyLogConfig wires the logs of an embedded service
// (XKMSService.SetTransparencyLog).
type TransparencyLogConfig = xkms.TransparencyLogConfig

// The entry kinds a caller may append (TransparencyLogAppendRequest.Kind).
// Each needs its own permission on transparency_log besides get.
const (
	// TransparencyLogKindExternal records an event of the caller's own:
	// Event names it. Permission: append_external.
	TransparencyLogKindExternal = tlog.KindExternal
	// TransparencyLogKindManifestHead records a manifest head. Permission:
	// append_manifest_head.
	TransparencyLogKindManifestHead = tlog.KindManifestHead
	// TransparencyLogKindManifestHeadRevoked revokes one, for a Reason.
	// Permission: revoke_manifest_head.
	TransparencyLogKindManifestHeadRevoked = tlog.KindManifestHeadRevoked
	// TransparencyLogKindManifestDeclaration records a manifest declaration.
	// Permission: append_manifest_declaration.
	TransparencyLogKindManifestDeclaration = tlog.KindManifestDeclaration
	// TransparencyLogKindManifestDeclarationRevoked revokes one, for a
	// Reason. Permission: revoke_manifest_declaration.
	TransparencyLogKindManifestDeclarationRevoked = tlog.KindManifestDeclarationRevoked
	// TransparencyLogKindRegistryRevision records a revision of a validation
	// registry. Permission: append_registry_revision.
	TransparencyLogKindRegistryRevision = tlog.KindRegistryRevision
)

// The logs of a tenant (the Log field of the requests).
const (
	// TransparencyLogIssuance holds the certificates the CA issued.
	TransparencyLogIssuance = tlog.LogIssuance
	// TransparencyLogImageSigning holds the images signed.
	TransparencyLogImageSigning = tlog.LogImageSigning
	// TransparencyLogRevocation holds the certificates revoked.
	TransparencyLogRevocation = tlog.LogRevocation
	// TransparencyLogExternal holds the external entries.
	TransparencyLogExternal = tlog.LogExternal
	// TransparencyLogManifest holds the manifest heads and declarations.
	TransparencyLogManifest = tlog.LogManifest
	// TransparencyLogValidationRegistry holds the registry revisions.
	TransparencyLogValidationRegistry = tlog.LogValidationRegistry
)

// The refusals of the verbs. An embedded Client returns these types. A gRPC,
// Unix-socket, REST or QUIC one returns its transport's error, which also
// matches the type with errors.As and errors.Is when the server names it; over
// MCP it is the transport's error only.
type (
	// TransparencyLogReservedKindError refuses a kind go-xkms writes itself.
	TransparencyLogReservedKindError = tlog.ReservedKindError
	// TransparencyLogUnknownKindError refuses a kind that does not exist.
	TransparencyLogUnknownKindError = tlog.UnknownKindError
	// TransparencyLogInvalidEntryError names the entry field refused; it
	// wraps one of the ErrTransparencyLog field errors.
	TransparencyLogInvalidEntryError = tlog.InvalidEntryError
	// TransparencyLogOfKindError refuses an append to a log its kind does
	// not belong to.
	TransparencyLogOfKindError = xkms.LogOfKindError
	// TransparencyLogTenantError refuses another tenant's log. Its fields are
	// empty at a remote Client: the server keeps the tenants to itself.
	TransparencyLogTenantError = xkms.TenantBindingError
	// TransparencyLogNotFoundError says the log has no entry yet.
	TransparencyLogNotFoundError = tlog.LogNotFoundError
	// TransparencyLogInvalidNameError refuses a malformed log name.
	TransparencyLogInvalidNameError = tlog.InvalidLogNameError
	// TransparencyLogIndexOutOfRangeError refuses an entry outside the tree.
	TransparencyLogIndexOutOfRangeError = tlog.IndexOutOfRangeError
	// TransparencyLogSizeOutOfRangeError refuses a tree the log has not
	// reached.
	TransparencyLogSizeOutOfRangeError = tlog.SizeOutOfRangeError
	// TransparencyLogUnsupportedKeyError says the log key cannot sign heads.
	TransparencyLogUnsupportedKeyError = tlog.UnsupportedKeyError
)

// The sentinel refusals of the verbs.
var (
	// ErrTransparencyLogNotConfigured says the server has no transparency log.
	ErrTransparencyLogNotConfigured = xkms.ErrNotConfigured
	// ErrTransparencyLogUnauthenticated says the call carries no identity.
	ErrTransparencyLogUnauthenticated = auth.ErrUnauthenticated
	// ErrTransparencyLogNoDelegation refuses a service principal the tenant
	// issued no delegation.
	ErrTransparencyLogNoDelegation = xkms.ErrNoDelegation
	// ErrTransparencyLogDigest refuses a digest that is no lower-case hex
	// SHA-256.
	ErrTransparencyLogDigest = tlog.ErrDigestInvalid
	// ErrTransparencyLogEvent refuses the event name of an external entry.
	ErrTransparencyLogEvent = tlog.ErrEventInvalid
	// ErrTransparencyLogReason refuses a revocation without a reason.
	ErrTransparencyLogReason = tlog.ErrReasonEmpty
	// ErrTransparencyLogField refuses a field the entry's kind has not.
	ErrTransparencyLogField = tlog.ErrFieldNotOfKind
)
