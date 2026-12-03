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

// DefaultKeyUseAuditRingCapacity is the size of the in-memory go-qrdb audit
// ring buffer AutoInitialize installs when its config names no key-use audit
// sink; it matches the embedded node's default audit ring.
const DefaultKeyUseAuditRingCapacity = 1024

// SetKeyUseAuditLogger sets the go-qrdb audit sink every key-use decision is
// written to; with nil every key use fails with ErrKeyUseAuditNotConfigured.
func (s *XKMSService) SetKeyUseAuditLogger(sink qrdbsdk.NodeAuditLogger) {
	s.keyUseAudit.store(sink)
}

// defaultKeyUseAudit is the key-use audit sink NewService installs on each
// service it builds. Its zero value installs none, so a production service
// fails every key use until its composition root calls SetKeyUseAuditLogger.
var defaultKeyUseAudit subsystem[qrdbsdk.NodeAuditLogger]

// SetDefaultKeyUseAuditLogger sets the key-use audit sink NewService installs
// on every service it builds afterwards; nil installs none. It is for test
// binaries (TestMain) that build services without a composition root; a host
// sets its sink with SetKeyUseAuditLogger.
func SetDefaultKeyUseAuditLogger(sink qrdbsdk.NodeAuditLogger) {
	defaultKeyUseAudit.store(sink)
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
	switch {
	case errors.As(err, &versionUnavailable), errors.As(err, &versionMissing):
		return audit.OutcomeDeny, KeyUseReasonVersionUnavailable, true
	case errors.As(err, &denied):
		return audit.OutcomeDeny, KeyUseReasonPolicyDenied, true
	case errors.As(err, &limit):
		return audit.OutcomeDeny, KeyUseReasonSafetyLimit, true
	case errors.As(err, &unavailable):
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
	return audit.Emit(ctx, sink, &audit.Event{
		Timestamp:  time.Now().UTC(),
		Subject:    auth.AuditActor(ctx),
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
