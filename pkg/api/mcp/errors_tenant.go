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

package mcp

import (
	"errors"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// tenantSentinelCodes maps the pkg/seal tenant/barrier domain errors and the
// xkms tenant-request validation sentinels onto JSON-RPC error codes,
// mirroring pkg/api/grpc/service_tenant.go's
// tenantErrorToGRPC.
var tenantSentinelCodes = []struct {
	sentinel error
	code     int
}{
	{seal.ErrTenantNotFound, sdkssh.JSONRPCCodeNotFound},
	// The composed go-qrdb TenantService reports an unknown tenant with its
	// own sentinel, and XKMSService's tenant binding refuses a foreign tenant
	// with an error that unwraps to it (xkms.TenantBindingError); both are
	// not-found so a foreign tenant reads exactly like a missing one.
	{qrdbsdk.ErrTenantMissing, sdkssh.JSONRPCCodeNotFound},
	{seal.ErrTenantAlreadyExists, sdkssh.JSONRPCCodeDuplicate},
	{seal.ErrEmptyTenantID, ErrCodeInvalidParams},
	{seal.ErrAlreadyInitialized, sdkssh.JSONRPCCodeDuplicate},
	{seal.ErrAlreadyUnsealed, sdkssh.JSONRPCCodeDuplicate},
	{seal.ErrNilSystemBarrier, ErrCodeServiceUnavailable},
	{xkms.ErrTenantPassphraseRequired, ErrCodeInvalidParams},
	{xkms.ErrTenantSharesRequired, ErrCodeInvalidParams},
	{xkms.ErrInvalidTenantID, ErrCodeInvalidParams},
	// JSON-RPC has no FailedPrecondition code; these fall to the same
	// internal floor mapKeyOpError's keyOpSentinelCodes doc explains.
	{seal.ErrSealed, ErrCodeInternalError},
	{seal.ErrNotInitialized, ErrCodeInternalError},
	{xkms.ErrTenantStrategyConflict, ErrCodeInternalError},
	{qrdbsdk.ErrSharedBarrierImmutable, ErrCodeInternalError},
	// A context with no identity is refused (go-xkms#2664).
	{auth.ErrUnauthenticated, ErrCodeUnauthorized},
}

// mapTenantError converts an error returned by the XKMSService tenant
// operations -- including the tenant binding's *xkms.TenantBindingError,
// which unwraps to seal.ErrTenantNotFound -- into a *KeyOpError, mirroring pkg/api/grpc/service_tenant.go's
// mapTenantError.
//
// Unlike PIN, PIV and barrier, tenant classification is not shared through
// pkg/api/apierrors: gRPC's mapTenantError does not classify from a plain
// sentinel table alone -- it type-asserts *qrdbsdk.EntitlementError and
// calls qrdbsdk.IsQuotaExceeded before ever consulting tenantErrorToGRPC --
// so a mechanical, message-preserving refactor into Sentinel -> Class would
// lose that behaviour. apierrors.go's own scoping comment excludes exactly
// this shape of classifier (the same reason mapPasswordError/mapCAError stay
// local); this function mirrors that exclusion for the same domain shape.
func mapTenantError(err error, operation string) error {
	if err == nil {
		return nil
	}

	var entErr *qrdbsdk.EntitlementError
	if errors.As(err, &entErr) {
		// Plan does not entitle the requested isolation/barrier mode or
		// feature, matching gRPC's codes.PermissionDenied for the same
		// *qrdbsdk.EntitlementError.
		return &KeyOpError{Code: ErrCodeForbidden, Err: &errs.Wrapped{Msg: operation, Err: err}}
	}
	if qrdbsdk.IsQuotaExceeded(err) {
		// Matches gRPC's codes.ResourceExhausted; JSON-RPC has no dedicated
		// member, so this renders through the same internal floor
		// apierrors.ClassResourceExhausted uses.
		return classified(ErrCodeInternalError, &errs.Wrapped{Msg: operation, Err: err})
	}

	for _, entry := range tenantSentinelCodes {
		if errors.Is(err, entry.sentinel) {
			return classified(entry.code, &errs.Wrapped{Msg: operation, Err: err})
		}
	}

	return &KeyOpError{Code: ErrCodeInternalError, Err: &errs.Wrapped{Msg: operation, Err: err}}
}
