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

package rest

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// Common errors
var (
	ErrInvalidRequest     = errors.New("invalid request")
	ErrInvalidBackend     = errors.New("invalid backend")
	ErrInvalidKeyType     = errors.New("invalid key type")
	ErrMissingAlgorithm   = errors.New("missing algorithm")
	ErrMissingKeyID       = errors.New("missing key_id")
	ErrMissingBackend     = errors.New("missing backend parameter")
	ErrMissingData        = errors.New("missing data")
	ErrMissingCiphertext  = errors.New("missing ciphertext")
	ErrInvalidKeyVersion  = errors.New("invalid key version: must be a positive integer")
	ErrBackendNotFound    = errors.New("backend not found")
	ErrInternalError      = errors.New("internal server error")
	ErrUnauthorized       = errors.New("unauthorized")
	ErrForbidden          = errors.New("forbidden")
	ErrServiceUnavailable = errors.New("service unavailable")

	// ErrAuthenticatorRequired is returned by NewServer when Config carries no
	// Authenticator. The constructor refuses to substitute a NoOp authenticator
	// because doing so would silently disable authentication; a caller that
	// really wants an unauthenticated server must pass
	// auth.NewNoOpAuthenticator() explicitly.
	ErrAuthenticatorRequired = errors.New("rest: authenticator is required")

	// ErrAuthorizerRequired is returned by NewServer when Config.EnableRBAC is
	// true but no usable RBACAuthorizer was supplied. The constructor refuses
	// to start a server that believes it enforces RBAC while every request
	// would in fact be allowed: enabling RBAC without a qrdb-backed authorizer
	// is a wiring bug, not a permissive deployment mode. Deployments that
	// really want an open gate leave EnableRBAC false.
	ErrAuthorizerRequired = errors.New("rest: authorizer is required when rbac is enabled")

	// ErrTenantAuthorizerUnavailable is answered (503) on a tenant lifecycle
	// route when the server holds no qrdb-backed authorizer to check the
	// route's tenant permissions (Config.TenantAuthorizer). The gate fails
	// closed: creating, reading and deleting tenants is never open.
	ErrTenantAuthorizerUnavailable = errors.New("rest: tenant routes need a qrdb-backed authorizer")

	// ErrTokenIssuerBackendRequired is returned by BuildTokenIssuer when
	// TokenIssuerParams carries a nil signing Backend.
	ErrTokenIssuerBackendRequired = errors.New("rest: token issuer requires a non-nil signing backend")

	// ErrSessionSigningKeyNoPublicKey is wrapped in a
	// SessionSigningKeyExportError when the backend's Signer for the session
	// signing key reports no public key.
	ErrSessionSigningKeyNoPublicKey = errors.New("rest: session signing key signer has no public key")

	// ErrWebAuthnConfigRequired is returned by BuildWebAuthnService when
	// WebAuthnServiceParams carries a nil Config.
	ErrWebAuthnConfigRequired = errors.New("rest: webauthn service requires a non-nil config")

	// ErrWebAuthnQRDBClientRequired is returned by BuildWebAuthnService when
	// WebAuthnServiceParams carries a nil QRDBClient: the qrdb identity plane
	// is the only store BuildWebAuthnService knows how to wire.
	ErrWebAuthnQRDBClientRequired = errors.New("rest: webauthn service requires a non-nil qrdb client")

	// ErrWebAuthnDAOFactoryRequired is returned by BuildWebAuthnService when
	// WebAuthnServiceParams carries a nil DAOFactory: credentials are DAO
	// entities, so there is nowhere to persist a passkey without one.
	ErrWebAuthnDAOFactoryRequired = errors.New("rest: webauthn service requires a non-nil DAO factory")

	// ErrWebAuthnServiceRequired is returned by NewServer when WebAuthnConfig
	// is set without the pre-built WebAuthnService the composition root owns.
	ErrWebAuthnServiceRequired = errors.New("rest: webauthn config requires a pre-built webauthn service")

	// ErrWebAuthnCredentialStoreDecoratorNil is returned by
	// BuildWebAuthnService when a configured
	// WebAuthnServiceParams.CredentialStoreDecorator returns nil. A nil
	// credential store would leave the relying party unable to persist or
	// read back a passkey, so construction fails closed rather than
	// producing a service whose registrations silently vanish.
	ErrWebAuthnCredentialStoreDecoratorNil = errors.New("rest: webauthn credential store decorator returned a nil store")

	// ErrAuthenticatorChainEmpty is returned by BuildAuthenticator when
	// neither a token issuer nor a qrdb client was supplied: there is no
	// session vehicle a caller could authenticate with.
	ErrAuthenticatorChainEmpty = errors.New("rest: no session-vehicle input available (need a token issuer or a qrdb client)")

	// ErrPIVLoginUnattestedWithAnchors is returned by NewServer when an
	// enabled PIVLogin sets both AttestationRoots and AllowUnattested. A
	// deployment that configures attestation trust requires the evidence;
	// accepting a login that fails it as "unattested" would be a fallback
	// around the very check the anchors configure.
	ErrPIVLoginUnattestedWithAnchors = errors.New("rest: piv login cannot allow unattested logins when attestation roots are configured")

	// ErrInvalidCORSOrigin is returned by CORSOptions.Validate (and so by
	// NewServer and apimodule.NewModule) for an allowed-origin entry that is
	// the wildcard "*" or not a bare http(s)://host[:port] origin.
	ErrInvalidCORSOrigin = errors.New("rest: invalid CORS allowed origin")

	// ErrPIVAttestationUnparseable is the profile failure for an attestation
	// certificate carrying a PIV attestation extension that does not decode.
	ErrPIVAttestationUnparseable = errors.New("rest: piv attestation carries an extension that does not decode")

	// ErrPIVAttestationClaimMissing is the profile failure for a certificate
	// lacking the firmware, serial, or PIN/touch policy claim every PIV slot
	// attestation carries.
	ErrPIVAttestationClaimMissing = errors.New("rest: certificate lacks the piv slot attestation claims")

	// ErrPIVAttestationPolicyUnknown is the profile failure for a PIN or
	// touch policy value this build does not recognise.
	ErrPIVAttestationPolicyUnknown = errors.New("rest: piv attestation carries an unrecognised pin or touch policy")
)

// writeError writes an error response to the client. The body carries
// err's text only when statusCode classifies it as a client-facing condition;
// an internal status (see isInternalStatus) carries ErrInternalError instead,
// and err itself is logged server-side (see clientErrorText). Every direct
// writeError(w, err, http.StatusInternalServerError) call is scrubbed here,
// so no call site can leak internal detail by forgetting to (go-xkms#1118).
func writeError(w http.ResponseWriter, err error, statusCode int) {
	writeErrorWithMessage(w, err, "", statusCode)
}

// writeErrorWithMessage writes an error response with a custom message. The
// error field is scrubbed exactly as writeError scrubs it; message is always
// a caller-chosen literal and is written as given. A not-leader error is
// answered with the redirect to the leader (redirectNotLeader) whatever
// statusCode the caller chose.
func writeErrorWithMessage(w http.ResponseWriter, err error, message string, statusCode int) {
	if redirectNotLeader(w, err) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)

	resp := ErrorResponse{
		Error:   clientErrorText(w, err, statusCode),
		Message: message,
		Code:    statusCode,
	}

	if encErr := json.NewEncoder(w).Encode(resp); encErr != nil {
		log.Printf("Failed to encode error response: %v", encErr)
	}
}

// isInternalStatus reports whether statusCode is the server-fault floor
// whose error text is withheld from the client. Every 5xx status is, except
// the three this package assigns only to a named, client-facing sentinel:
// 507 Insufficient Storage (a TPM with no NV space left),
// 501 Not Implemented (a backend capability boundary such as
// backend.ErrExportNotSupported or xkms.ErrOperationNotSupported,
// apierrors.ClassUnimplemented) and 503 Service Unavailable (an unconfigured
// subsystem or a sealed barrier such as ErrBarrierNotConfigured or
// seal.ErrSealed, apierrors.ClassUnavailable). A 500 is by construction the
// unclassified floor mapErrorToStatusCode, mapKeyOpError and every handler
// switch fall through to.
func isInternalStatus(statusCode int) bool {
	return statusCode >= http.StatusInternalServerError &&
		statusCode != http.StatusNotImplemented &&
		statusCode != http.StatusServiceUnavailable &&
		statusCode != http.StatusInsufficientStorage
}

// clientErrorText returns the text an error response may carry for err at
// statusCode. A client-facing status returns err's own text: those errors
// are the classified sentinels and validation failures written for the
// caller. An internal status returns ErrInternalError's fixed text and logs
// err with the request's method, path and correlation ID (see
// errorLogMiddleware), so the detail -- a storage path, a backend or library
// message, a barrier state -- reaches the operator and never the caller
// (go-xkms#1118). An err that already is ErrInternalError was withheld by
// its call site, which logged its own detail, so it is not logged again.
func clientErrorText(w http.ResponseWriter, err error, statusCode int) string {
	if !isInternalStatus(statusCode) {
		return err.Error()
	}
	if !errors.Is(err, ErrInternalError) {
		logWithheldError(w, err, statusCode)
	}
	return ErrInternalError.Error()
}

// writeUnauthenticated is the one place this transport answers a call the
// service refused for carrying no caller identity: 401 Authentication
// required, whichever group's writer sees it. It reports whether it wrote the
// response; any other error is left to the group's writer.
func writeUnauthenticated(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, auth.ErrUnauthenticated) {
		return false
	}
	writeErrorWithMessage(w, ErrUnauthorized, "Authentication required", http.StatusUnauthorized)
	return true
}

// mapErrorToStatusCode maps errors to HTTP status codes.
func mapErrorToStatusCode(err error) int {
	// Tenant entitlement / barrier-mode / quota denials propagated from the
	// embedded go-qrdb TenantService. Map them to precise client-facing statuses
	// instead of a generic 500 so operators see the actual denial reason.
	var entErr *qrdbsdk.EntitlementError
	switch {
	case errors.As(err, &entErr):
		// Plan does not entitle the requested isolation mode / barrier mode /
		// feature.
		return http.StatusForbidden
	case errors.Is(err, auth.ErrUnauthenticated):
		// A service refuses a context with no identity (go-xkms#2664).
		return http.StatusUnauthorized
	case errors.Is(err, qrdbsdk.ErrTenantMissing):
		// go-qrdb's TenantService reports an unknown tenant with its own
		// sentinel (pkg/tenant.ErrTenantNotFound), distinct from the seal
		// package's ErrTenantNotFound handleTenantError checks directly.
		return http.StatusNotFound
	case errors.Is(err, qrdbsdk.ErrTenantExists):
		// go-qrdb's TenantService reports a duplicate tenant with its own
		// sentinel (pkg/tenant.ErrTenantAlreadyExists), distinct from the
		// seal package's ErrTenantAlreadyExists.
		return http.StatusConflict
	case errors.Is(err, qrdbsdk.ErrSharedBarrierImmutable):
		// A shared-barrier tenant's barrier mode cannot be changed in place.
		return http.StatusConflict
	case qrdbsdk.IsQuotaExceeded(err):
		// Resource quota for the tenant's plan is exhausted.
		return http.StatusTooManyRequests
	case errors.Is(err, storage.ErrNotFound),
		errors.Is(err, backend.ErrKeyNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrInvalidRequest),
		errors.Is(err, ErrInvalidBackend),
		errors.Is(err, ErrInvalidKeyType),
		errors.Is(err, ErrMissingAlgorithm),
		errors.Is(err, ErrMissingKeyID),
		errors.Is(err, ErrMissingBackend),
		errors.Is(err, ErrMissingData),
		errors.Is(err, ErrMissingCiphertext),
		errors.Is(err, backend.ErrInvalidKeyType),
		errors.Is(err, backend.ErrInvalidKeyPartition),
		errors.Is(err, backend.ErrAsymmetricKeyExportNotAllowed):
		return http.StatusBadRequest
	case errors.Is(err, storage.ErrAlreadyExists):
		return http.StatusConflict
	case errors.Is(err, ErrServiceUnavailable):
		return http.StatusServiceUnavailable
	// A backend that categorically cannot import or export -- the assertion
	// against backend.ImportBackend / backend.ExportBackend failed outright,
	// so no key or operation on this backend was ever going to succeed here
	// -- is a capability boundary, not a fault: 501, matching how
	// xkms.ErrOperationNotSupported is reported by mapKeyOpError for the same
	// reason on the crypto RPCs. So is a backend that cannot seal.
	case errors.Is(err, backend.ErrExportNotSupported),
		errors.Is(err, backend.ErrImportNotSupported),
		errors.Is(err, xkms.ErrSealingNotSupported):
		return http.StatusNotImplemented
	// A specific key that exists but was not created with Exportable=true is
	// a policy refusal on that key, not a missing backend capability: 403,
	// distinct from the 501 above.
	case errors.Is(err, backend.ErrKeyNotExportable):
		return http.StatusForbidden
	default:
		return http.StatusInternalServerError
	}
}

// handleError is a convenience function that maps the error to a status code
// and writes the error response. A clustered not-leader condition is a 421
// naming the leader, as for every writeError caller.
func handleError(w http.ResponseWriter, err error) {
	if writeUnauthenticated(w, err) {
		return
	}
	statusCode := mapErrorToStatusCode(err)
	writeError(w, err, statusCode)
}

// NotLeaderResponse is the JSON body returned for a clustered not-leader
// condition. It carries the leader's Raft coordinates, and — when resolvable
// — the leader's dialable API address, so the client can retry the write
// against the current leader without out-of-band knowledge of the topology.
type NotLeaderResponse struct {
	Error            string `json:"error"`
	ShardID          uint64 `json:"shard_id"`
	LeaderID         uint64 `json:"leader_id"`
	LeaderAddress    string `json:"leader_address,omitempty"`
	LeaderAPIAddress string `json:"leader_api_address,omitempty"`
}

// writeNotLeader writes a 421 Misdirected Request response for a clustered
// write that reached a follower. The leader's Raft address (when known) is
// echoed in the X-XKMS-Leader-Address header and the JSON body; the leader's
// dialable API address (when resolved by redirectNotLeader) is echoed in the
// X-XKMS-Leader-API-Address header and the JSON body. Neither header is ever
// emitted empty: an unresolved value is simply omitted, which callers treat
// as "unknown" rather than "empty string".
func writeNotLeader(w http.ResponseWriter, nl *xkms.ErrNotLeader) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-XKMS-Shard-ID", strconv.FormatUint(nl.ShardID, 10))
	if nl.LeaderID != 0 {
		w.Header().Set("X-XKMS-Leader-ID", strconv.FormatUint(nl.LeaderID, 10))
	}
	if nl.LeaderAddress != "" {
		w.Header().Set("X-XKMS-Leader-Address", nl.LeaderAddress)
	}
	if nl.LeaderAPIAddress != "" {
		w.Header().Set("X-XKMS-Leader-API-Address", nl.LeaderAPIAddress)
	}
	w.WriteHeader(http.StatusMisdirectedRequest)

	resp := NotLeaderResponse{
		Error:            nl.Error(),
		ShardID:          nl.ShardID,
		LeaderID:         nl.LeaderID,
		LeaderAddress:    nl.LeaderAddress,
		LeaderAPIAddress: nl.LeaderAPIAddress,
	}
	if encErr := json.NewEncoder(w).Encode(resp); encErr != nil {
		log.Printf("Failed to encode not-leader response: %v", encErr)
	}
}

// writeJSON writes a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, data interface{}, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)

	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("Failed to encode JSON response: %v", err)
		writeError(w, err, http.StatusInternalServerError)
	}
}
