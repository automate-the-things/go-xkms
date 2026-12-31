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
	"context"
	"errors"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// KeyUseAuditAction is the audit action of a per-key policy gate decision.
const KeyUseAuditAction = "key_use"

// Reasons recorded on a key-use audit event.
const (
	KeyUseReasonAllowed        = "allowed"
	KeyUseReasonPolicyDenied   = "policy_denied"
	KeyUseReasonSafetyLimit    = "safety_limit"
	KeyUseReasonKeyUnavailable = "key_unavailable"
	// KeyUseReasonVersionUnavailable denies a use whose selected version is
	// disabled, destroyed or missing.
	KeyUseReasonVersionUnavailable = "version_unavailable"
)

// ErrKeyUseAuditNotConfigured refuses every key use, gated or not, when no
// key-use audit sink is set.
var ErrKeyUseAuditNotConfigured = errors.New("xkms: key-use audit sink not configured")

// SetKeyUseAuditLogger sets the go-qrdb audit sink every key-use decision is
// written to; with nil every key use fails with ErrKeyUseAuditNotConfigured.
func (s *XKMSService) SetKeyUseAuditLogger(sink qrdbsdk.NodeAuditLogger) {
	s.keyUseAudit.store(sink)
}

// keyUseDecision maps the gate's result to an audit outcome and reason; it
// reports false for an error that is not a policy decision (a store or
// resolution failure).
func keyUseDecision(err error) (outcome, reason string, decided bool) {
	if err == nil {
		return audit.OutcomeAllow, KeyUseReasonAllowed, true
	}
	var denied *keypolicy.PolicyDeniedError
	var limit *keypolicy.SafetyLimitError
	var unavailable *keypolicy.KeyUnavailableError
	var versionUnavailable *keyversion.VersionUnavailableError
	var versionMissing *KeyVersionMissingError
	var versionNotFound *keyversion.VersionNotFoundError
	var versionRequired *keyversion.KeyVersionRequiredError
	var notCurrent *KeyVersionNotCurrentError
	switch {
	case errors.As(err, &versionUnavailable), errors.As(err, &versionMissing), errors.As(err, &versionNotFound),
		errors.As(err, &versionRequired), errors.As(err, &notCurrent), errors.Is(err, errKeyHandleKeyChanged):
		// A use that must name a version and did not is refused for the
		// version it selects, as one naming an unusable version is.
		return audit.OutcomeDeny, KeyUseReasonVersionUnavailable, true
	case errors.As(err, &denied), errors.Is(err, ErrKeySensitive), errors.Is(err, backend.ErrKeyNotExportable),
		errors.Is(err, backend.ErrAsymmetricKeyExportNotAllowed), errors.As(err, new(*rsaKeySizeRefusal)),
		isPolicyRefusal(err):
		// A sensitive or non-exportable key's export, a plaintext export
		// of an asymmetric key's private material, a copy of an RSA key
		// below the size floor, and a use the crypto policy refuses for
		// its algorithm, are refused by policy.
		return audit.OutcomeDeny, KeyUseReasonPolicyDenied, true
	case errors.As(err, &limit):
		return audit.OutcomeDeny, KeyUseReasonSafetyLimit, true
	case errors.As(err, &unavailable), errors.Is(err, ErrKeyDeletionInProgress):
		return audit.OutcomeDeny, KeyUseReasonKeyUnavailable, true
	}
	return "", "", false
}

// auditKeyUse writes one key-use event for a gate decision on k. It carries
// identifiers only, never key material.
func (s *XKMSService) auditKeyUse(ctx context.Context, k *versionedKey, op keypolicy.Operation, version, outcome, reason string) error {
	sink := s.keyUseAudit.load()
	if sink == nil {
		return ErrKeyUseAuditNotConfigured
	}
	tenant := qrdbsdk.NormalizeTenantID(k.tenant)
	actor := auth.AuditActor(ctx)
	if actor == "" && s.localService {
		actor = auth.LocalServiceSubject
	}
	if actor == "" {
		// Every event names who used the key: an in-process call that
		// carries no identity and no local-caller mark is recorded under
		// the unauthenticated subject, never with an empty actor.
		actor = KeyUseUnauthenticatedSubject
	}
	// The event is stored under the key's tenant. audit.Emit takes the
	// tenant of the context's identity, which is another one when a caller
	// uses a system-owned key (a PIV slot's), so the event is emitted under
	// a copy of the identity in the key's tenant. The caller stays its actor.
	if id := auth.GetIdentity(ctx); id != nil {
		owner := *id
		owner.TenantID = tenant
		ctx = auth.WithIdentity(ctx, &owner)
	}
	return audit.Emit(ctx, sink, &audit.Event{
		Timestamp:  time.Now().UTC(),
		Subject:    actor,
		Action:     KeyUseAuditAction,
		Resource:   "keys",
		ResourceID: k.keyID,
		Outcome:    outcome,
		TenantID:   tenant,
		Details: map[string]string{
			"tenant":    tenant,
			"backend":   k.backendName,
			"key_id":    k.keyID,
			"version":   version,
			"operation": string(op),
			"reason":    reason,
		},
	})
}

// KeyUseUnauthenticatedSubject is the actor of a key-use event whose context
// names no principal: no identity subject, no local-caller mark, and a
// service that is not a local one. No key-use event has an empty actor.
const KeyUseUnauthenticatedSubject = "xkms:unauthenticated"
