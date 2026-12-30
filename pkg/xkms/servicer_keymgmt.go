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
	"crypto"
	"crypto/fips140"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// backendTestSize is the size, in bytes, of the random secret BackendTest
// seals and unseals.
const backendTestSize = 32

// Backend health a BackendStatus response reports.
const (
	backendHealthy     = "healthy"
	backendUnavailable = "unavailable"
)

// Safety report formats SafetyReport accepts. The format names the
// rendering a client asks for; the response carries the same data for each.
var safetyReportFormats = map[string]bool{"": true, "json": true, "table": true, "prometheus": true}

// keyStatusOf maps a record's status to the status a response reports. A
// revoked key is reported compromised: revocation is how a compromised key
// is taken out of service.
var keyStatusOf = map[keypolicy.Status]transport.KeyStatus{
	keypolicy.StatusEnabled:  transport.KeyStatusEnabled,
	keypolicy.StatusDisabled: transport.KeyStatusDisabled,
	keypolicy.StatusRevoked:  transport.KeyStatusCompromised,

	keypolicy.StatusPendingDeletion: transport.KeyStatusPendingDeletion,
}

// settableKeyStatus maps the statuses UpdateKeyStatus sets on a key to the
// record status. An enabled key stores no status, so a record holding only
// that is empty. Revocation is RevokeKey's; the other statuses describe a
// lifecycle the service drives itself.
var settableKeyStatus = map[transport.KeyStatus]keypolicy.Status{
	transport.KeyStatusEnabled:  "",
	transport.KeyStatusDisabled: keypolicy.StatusDisabled,
}

// settableVersionState maps the statuses UpdateKeyStatus sets on one key
// version to its version state.
var settableVersionState = map[transport.KeyStatus]keyversion.State{
	transport.KeyStatusEnabled:  keyversion.StateEnabled,
	transport.KeyStatusDisabled: keyversion.StateDisabled,
}

// symmetricKeyAlgorithms maps a symmetric key's algorithm to the algorithm
// a response reports.
var symmetricKeyAlgorithms = map[types.SymmetricAlgorithm]transport.KeyAlgorithm{
	types.SymmetricAES128GCM:         transport.KeyAlgorithmAES128GCM,
	types.SymmetricAES192GCM:         transport.KeyAlgorithmAES192GCM,
	types.SymmetricAES256GCM:         transport.KeyAlgorithmAES256GCM,
	types.SymmetricChaCha20Poly1305:  transport.KeyAlgorithmChaCha20Poly1305,
	types.SymmetricXChaCha20Poly1305: transport.KeyAlgorithmXChaCha20Poly1305,
}

// hmacKeyAlgorithms maps an HMAC key's hash to the algorithm a response
// reports.
var hmacKeyAlgorithms = map[crypto.Hash]transport.KeyAlgorithm{
	crypto.SHA256: transport.KeyAlgorithmHMACSHA256,
	crypto.SHA384: transport.KeyAlgorithmHMACSHA384,
	crypto.SHA512: transport.KeyAlgorithmHMACSHA512,
}

// rsaKeyAlgorithms maps an RSA key's modulus size to the algorithm a
// response reports.
var rsaKeyAlgorithms = map[int]transport.KeyAlgorithm{
	types.RSAKeySize2048: transport.KeyAlgorithmRSA2048,
	types.RSAKeySize3072: transport.KeyAlgorithmRSA3072,
	types.RSAKeySize4096: transport.KeyAlgorithmRSA4096,
}

// ecdsaKeyAlgorithms maps an ECDSA key's curve name to the algorithm a
// response reports.
var ecdsaKeyAlgorithms = map[string]transport.KeyAlgorithm{
	"P-256": transport.KeyAlgorithmECDSAP256,
	"P-384": transport.KeyAlgorithmECDSAP384,
	"P-521": transport.KeyAlgorithmECDSAP521,
}

// asymmetricUsages maps a public key algorithm to the uses of its keys.
var asymmetricUsages = map[x509.PublicKeyAlgorithm][]transport.KeyUsage{
	x509.RSA: {
		transport.KeyUsageSign, transport.KeyUsageVerify, transport.KeyUsageEncrypt,
		transport.KeyUsageDecrypt, transport.KeyUsageWrapKey,
	},
	x509.ECDSA:   {transport.KeyUsageSign, transport.KeyUsageVerify},
	x509.Ed25519: {transport.KeyUsageSign, transport.KeyUsageVerify},
}

// GetPublicKey returns the DER SubjectPublicKeyInfo (RFC 5280 §4.1.2.7) of a
// key version: req.Version, or the current version when zero. A symmetric
// key has no public half and is refused.
func (s *XKMSService) GetPublicKey(ctx context.Context, req *transport.GetPublicKeyRequest) (*transport.GetPublicKeyResponse, error) {
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil get public key request"}
	}
	if req.Version > math.MaxUint32 {
		return nil, &InvalidKeyPolicyError{Field: "version", Reason: "over " + strconv.FormatUint(math.MaxUint32, 10)}
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	v, err := k.use(uint32(req.Version))
	if err != nil {
		return nil, err
	}
	if v.attrs.IsSymmetric() {
		return nil, &KeyKindError{KeyID: k.keyID, Operation: "get public key", Reason: "a symmetric key has no public key"}
	}

	pub, err := versionPublicKey(ctx, k.backend, v.attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "get public key", KeyID: k.keyID, Err: err}
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "marshal public key", KeyID: k.keyID, Err: err}
	}
	return &transport.GetPublicKeyResponse{
		KeyID:     k.keyID,
		PublicKey: der,
		Algorithm: keyAlgorithmOf(v.attrs),
		Version:   uint64(v.number),
		Timestamp: time.Now().Unix(),
	}, nil
}

// versionPublicKey returns the public key of the key version attrs in b:
// from its private key when the backend returns one, which covers the
// software agreement keys that neither sign nor decrypt, else through its
// signer or decrypter. The cloud KMS backends return no private key from
// GetKey for a non-extractable key.
func versionPublicKey(ctx context.Context, b Backend, attrs *types.KeyAttributes) (crypto.PublicKey, error) {
	priv, err := b.GetKey(ctx, attrs)
	// A cloud KMS provider returns no private key for a non-extractable key,
	// which the composite backend reports as ErrPublicKeyExtraction: the
	// public key is then read through the key's signer or decrypter, and a
	// key neither reaches is still an error.
	var noKey *ErrPublicKeyExtraction
	if errors.As(err, &noKey) || (err == nil && priv == nil) {
		return backendPublicKey(ctx, b, attrs)
	}
	if err != nil {
		return nil, err
	}
	return publicKeyOf(priv)
}

// RevokeKey takes a key out of service for good: every later use of it is
// refused. Revocation is terminal; the key stays in its backend so data it
// protected can be recovered by an operator, never by the service. A key
// pending deletion stays pending deletion and is still purged; cancelling
// its deletion leaves it revoked.
func (s *XKMSService) RevokeKey(ctx context.Context, req *transport.RevokeKeyRequest) (*transport.RevokeKeyResponse, error) {
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil revoke key request"}
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	status := transport.KeyStatusCompromised
	if _, err := s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.RevokeReason = req.Reason
		// A key pending deletion stays pending deletion so the purge still
		// destroys it; the revocation becomes the state a cancel restores.
		if rec.EffectiveStatus() == keypolicy.StatusPendingDeletion {
			rec.PriorStatus = keypolicy.StatusRevoked
			status = transport.KeyStatusPendingDeletion
			return nil
		}
		rec.Status = keypolicy.StatusRevoked
		status = transport.KeyStatusCompromised
		return nil
	}); err != nil {
		return nil, err
	}
	return &transport.RevokeKeyResponse{KeyID: k.keyID, Status: status, Timestamp: time.Now().Unix()}, nil
}

// UpdateKeyStatus enables or disables a key: one version when req.Version is
// set, through its version record, else the whole key, through its policy
// record. A revoked key cannot change status.
func (s *XKMSService) UpdateKeyStatus(ctx context.Context, req *transport.UpdateKeyStatusRequest) (*transport.UpdateKeyStatusResponse, error) {
	if err := requireIdentity(ctx, "update key status"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil update key status request"}
	}
	if req.Version > math.MaxUint32 {
		return nil, &InvalidKeyPolicyError{Field: "version", Reason: "over " + strconv.FormatUint(math.MaxUint32, 10)}
	}
	if req.Version > 0 {
		return s.updateVersionStatus(ctx, req)
	}

	status, ok := settableKeyStatus[req.Status]
	if !ok {
		return nil, &InvalidKeyPolicyError{Field: "status", Reason: "want enabled or disabled; revoke a key with RevokeKey"}
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	if _, err := s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, _ time.Time) error {
		if rec.Status == keypolicy.StatusRevoked || rec.Status == keypolicy.StatusPendingDeletion {
			return &KeyStatusTransitionError{KeyID: k.keyID, From: string(rec.Status), To: string(req.Status)}
		}
		rec.Status = status
		return nil
	}); err != nil {
		return nil, err
	}
	return &transport.UpdateKeyStatusResponse{KeyID: k.keyID, Status: req.Status, Timestamp: time.Now().Unix()}, nil
}

// updateVersionStatus enables or disables one version of a key.
func (s *XKMSService) updateVersionStatus(ctx context.Context, req *transport.UpdateKeyStatusRequest) (*transport.UpdateKeyStatusResponse, error) {
	state, ok := settableVersionState[req.Status]
	if !ok {
		return nil, &InvalidKeyPolicyError{Field: "status", Reason: "a key version is enabled or disabled"}
	}
	changed, err := s.setKeyVersionState(ctx, &transport.KeyVersionRequest{
		Backend: req.Backend,
		KeyID:   req.KeyID,
		Version: uint32(req.Version),
	}, state)
	if err != nil {
		return nil, err
	}
	return &transport.UpdateKeyStatusResponse{
		KeyID:     changed.KeyID,
		Version:   req.Version,
		Status:    req.Status,
		Timestamp: time.Now().Unix(),
	}, nil
}

// GetKeyMetadata returns a key's metadata: what its backend holds (algorithm,
// exportability) with what its record holds (status, name, tags, policy).
func (s *XKMSService) GetKeyMetadata(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyMetadataResponse, error) {
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil key metadata request"}
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	rec, err := s.loadPolicyRecord(ctx, k)
	if err != nil {
		return nil, err
	}
	md, err := s.keyMetadataAt(ctx, k, rec)
	if err != nil {
		return nil, err
	}
	return &transport.KeyMetadataResponse{Metadata: md, Timestamp: time.Now().Unix()}, nil
}

// keyMetadataAt returns the metadata of k with rec's counters for the
// version it reports. Counters of an older version are reported as the
// current version's (none yet, as admission would move them); counters of a
// newer version mean k was resolved before a rotation, so k is resolved again.
func (s *XKMSService) keyMetadataAt(ctx context.Context, k *versionedKey, rec *keypolicy.Record) (*transport.KeyMetadata, error) {
	for range maxPolicyChargeAttempts {
		view := *rec
		if view.Material(k.record.Current) {
			md := keyMetadataOf(k, &view)
			if s.keyPolicies.load() == nil {
				// Nothing counts uses without a policy store: report no
				// statistics rather than zero counts.
				md.UsageStats = nil
			}
			return md, nil
		}
		fresh, err := s.resolveKeyOf(ctx, k.backend, k.backendName, k.keyID, k.tenant)
		if err != nil {
			return nil, err
		}
		k = fresh
	}
	return nil, &KeyPolicyConflictError{KeyID: k.keyID, Backend: k.backendName}
}

// UpdateKeyMetadata sets a key's display name and description when given,
// merges req.Tags into its tags and removes req.RemoveTags.
func (s *XKMSService) UpdateKeyMetadata(ctx context.Context, req *transport.UpdateKeyMetadataRequest) (*transport.KeyMetadataResponse, error) {
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil update key metadata request"}
	}
	if _, empty := req.Tags[""]; empty {
		return nil, &InvalidKeyPolicyError{Field: "tags", Reason: "a tag name is empty"}
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	// Clearing deletion protection is audited before it is committed: the
	// change refuses to clear it (errClearUnaudited) until the event has
	// reached the audit sink, so no failed emission leaves the key deletable
	// unaudited, and a retry of a failed clear finds protection still set
	// and audits again. Should the commit then fail, the event records a
	// clear that was attempted.
	audited := false
	update := func(rec *keypolicy.Record, _ time.Time) error {
		if req.DeletionProtection != nil && !*req.DeletionProtection && rec.DeletionProtection && !audited {
			return errClearUnaudited
		}
		if req.Name != "" {
			rec.DisplayName = req.Name
		}
		if req.Description != "" {
			rec.Description = req.Description
		}
		if len(req.Tags) > 0 && rec.Tags == nil {
			rec.Tags = make(map[string]string, len(req.Tags))
		}
		for name, value := range req.Tags {
			rec.Tags[name] = value
		}
		for _, name := range req.RemoveTags {
			delete(rec.Tags, name)
		}
		if req.DeletionProtection != nil {
			rec.DeletionProtection = *req.DeletionProtection
		}
		return nil
	}
	rec, err := s.updatePolicyRecord(ctx, k, update)
	if errors.Is(err, errClearUnaudited) {
		if err := s.auditDeletionProtectionCleared(ctx, k); err != nil {
			return nil, err
		}
		audited = true
		rec, err = s.updatePolicyRecord(ctx, k, update)
	}
	if err != nil {
		return nil, err
	}
	md, err := s.keyMetadataAt(ctx, k, rec)
	if err != nil {
		return nil, err
	}
	return &transport.KeyMetadataResponse{Metadata: md, Timestamp: time.Now().Unix()}, nil
}

// errClearUnaudited stops an update that would clear deletion protection
// before its audit event is recorded (UpdateKeyMetadata).
var errClearUnaudited = errors.New("deletion protection clear not yet audited")

// ErrAuditSinkRequired refuses clearing a key's deletion protection on a
// service with no audit sink: the SPEC row requires the clear be audited,
// and with no sink no event would be recorded.
var ErrAuditSinkRequired = fmt.Errorf("%w: an audit sink is required to clear deletion protection", ErrNotConfigured)

// auditActionClearDeletionProtection is the audit action of turning a key's
// deletion protection off.
const auditActionClearDeletionProtection = "keys:deletion-protection:clear"

// auditDeletionProtectionCleared emits the audit event the SPEC row requires
// when k's deletion protection is turned off, in the shape of the service's
// other audit events (authorizeAudited). A sink that fails the emit fails
// the call, as it does for authorization events.
func (s *XKMSService) auditDeletionProtectionCleared(ctx context.Context, k *versionedKey) error {
	if s.auditLogger == nil {
		return ErrAuditSinkRequired
	}
	event := &audit.Event{
		Timestamp: time.Now(),
		Action:    auditActionClearDeletionProtection,
		Resource:  "keys/" + k.backendName + "/" + k.keyID,
		Outcome:   audit.OutcomeAllow,
		Details:   map[string]string{"layer": "service", "backend": k.backendName, "key_id": k.keyID},
	}
	if identity := auth.GetIdentity(ctx); identity != nil {
		event.Subject = identity.Subject
	}
	if k.tenant != "" {
		event.Details["target_tenant"] = k.tenant
	}
	return audit.Emit(ctx, s.auditLogger, event)
}

// SetKeyPolicy sets or replaces a key's access policy. Each replacement
// gets the next policy version. A policy narrows what RBAC grants and never
// widens it.
func (s *XKMSService) SetKeyPolicy(ctx context.Context, req *transport.SetKeyPolicyRequest) (*transport.SetKeyPolicyResponse, error) {
	if err := requireIdentity(ctx, "set key policy"); err != nil {
		return nil, err
	}
	if req == nil || req.Policy == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil key policy request"}
	}
	if req.Policy.RequireMFA {
		return nil, &UnenforceablePolicyError{KeyID: req.KeyID, Field: "require_mfa", Reason: "the service has no per-operation MFA challenge"}
	}
	operations, err := policyOperations(req.Policy.AllowedOperations)
	if err != nil {
		return nil, err
	}
	if req.Policy.ExpiresAt < 0 {
		return nil, &InvalidKeyPolicyError{Field: "expires_at", Reason: "negative"}
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	rec, err := s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, now time.Time) error {
		var version uint64 = 1
		if rec.Policy != nil {
			version = rec.Policy.Version + 1
		}
		// A usage limit counts the uses from when a usage count was first
		// limited: uses the record counted only for reporting, under no
		// limit, consume no allowance, and replacing a limited policy keeps
		// the uses already counted against it.
		usesBase := rec.Usage.Uses
		if rec.Policy != nil && rec.Policy.MaxUsageCount > 0 {
			usesBase = rec.Policy.UsesBase
		}
		rec.Policy = &keypolicy.Policy{
			UsesBase:          usesBase,
			Version:           version,
			AllowedOperations: operations,
			AllowedPrincipals: req.Policy.AllowedPrincipals,
			DeniedPrincipals:  req.Policy.DeniedPrincipals,
			ExpiresAt:         req.Policy.ExpiresAt,
			RotationRequired:  req.Policy.RotationRequired,
			MaxUsageCount:     req.Policy.MaxUsageCount,
			UpdatedAt:         now.Unix(),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &transport.SetKeyPolicyResponse{KeyID: k.keyID, PolicyVersion: rec.Policy.Version, Timestamp: time.Now().Unix()}, nil
}

// policyOperations converts a policy's allowed operations, refusing one the
// policy cannot name.
func policyOperations(usages []transport.KeyUsage) ([]keypolicy.Operation, error) {
	if len(usages) == 0 {
		return nil, nil
	}
	operations := make([]keypolicy.Operation, len(usages))
	for i, usage := range usages {
		op := keypolicy.Operation(usage)
		if !op.Valid() {
			return nil, &InvalidKeyPolicyError{Field: "allowed_operations", Reason: "unknown operation " + strconv.Quote(string(usage))}
		}
		operations[i] = op
	}
	return operations, nil
}

// GetKeyPolicy returns a key's access policy. A key without one has a nil
// Policy: RBAC alone governs it.
func (s *XKMSService) GetKeyPolicy(ctx context.Context, req *transport.KeyManagementRequest) (*transport.GetKeyPolicyResponse, error) {
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil key policy request"}
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	rec, err := s.loadPolicyRecord(ctx, k)
	if err != nil {
		return nil, err
	}
	return &transport.GetKeyPolicyResponse{Policy: keyPolicyOf(k.keyID, rec.Policy), Timestamp: time.Now().Unix()}, nil
}

// DeleteKeyPolicy removes a key's access policy, so RBAC alone governs it
// again.
func (s *XKMSService) DeleteKeyPolicy(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyManagementResponse, error) {
	return s.clearPolicyField(ctx, req, func(rec *keypolicy.Record) { rec.Policy = nil })
}

// SetKeyRotationPolicy sets or replaces a key's rotation policy. An enabled
// policy schedules the next rotation one interval from now unless it names
// one; RotateKey moves it on by an interval each time the key rotates. A
// policy with rotation_required set refuses the key once that time passes.
func (s *XKMSService) SetKeyRotationPolicy(ctx context.Context, req *transport.SetKeyRotationPolicyRequest) (*transport.KeyRotationPolicyResponse, error) {
	if err := requireIdentity(ctx, "set key rotation policy"); err != nil {
		return nil, err
	}
	if req == nil || req.Policy == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil key rotation policy request"}
	}
	if err := checkRotationPolicy(req.KeyID, req.Policy); err != nil {
		return nil, err
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	// A key the scheduler could never rotate is refused now, not at every
	// tick: a service without a version store records no rotation.
	if req.Policy.AutoRotate {
		if _, err := s.requireVersionStore(); err != nil {
			return nil, err
		}
		// A key its consumers resolve by exact backend name -- the
		// barrier's seal wrapping key, a TPM2 PIV slot key -- would gain
		// versions they never use, as RotateScopeKeys reports it.
		if reason, pinned := pinnedKeyReason(k.backend, k.keyID); pinned {
			return nil, &KeyRotationUnsupportedError{KeyID: k.keyID, Reason: reason}
		}
		if err := checkRotatable(k.representative()); err != nil {
			return nil, err
		}
	}
	if s.rotationPolicyHook != nil {
		s.rotationPolicyHook(k.keyID)
	}
	// The version the schedule is set for is read, and the policy written,
	// while no rotation can commit, on this node or another: a schedule
	// stored for a version already replaced is moved on by the next tick,
	// which drops the date asked for (rotationReconciled).
	claim, err := s.claimVersions(ctx, k.tenant, k.backendName, k.keyID)
	if err != nil {
		return nil, err
	}
	defer func() {
		// The policy is stored whatever follows; a claim left behind expires.
		if err := claim.Release(ctx, false); err != nil {
			slog.Warn("key rotation policy: version claim not released",
				"backend", k.backendName, "key_id", k.keyID, "error", err)
		}
	}()
	if k, err = s.resolveKeyIn(ctx, req.Backend, req.KeyID); err != nil {
		return nil, err
	}
	rec, err := s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, now time.Time) error {
		next := req.Policy.NextRotation
		if req.Policy.Enabled && next == 0 {
			next = rotationDeadline(now.Unix(), req.Policy.IntervalSeconds)
		}
		rot := &keypolicy.Rotation{
			Enabled:          req.Policy.Enabled,
			IntervalSeconds:  req.Policy.IntervalSeconds,
			NextRotation:     next,
			AutoRotate:       req.Policy.AutoRotate,
			RetainVersions:   req.Policy.RetainVersions,
			ScheduledVersion: currentVersionOf(k),
		}
		keepDueMark(rec.Rotation, rot, req.Policy.NextRotation, now)
		rec.Rotation = rot
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &transport.KeyRotationPolicyResponse{KeyID: k.keyID, Policy: rotationPolicyOf(rec.Rotation), Timestamp: time.Now().Unix()}, nil
}

// keepDueMark carries onto rot, the policy being saved, the due mark a use
// left on old, the stored policy (Rotation.Deadline). Only the use that
// crosses the rotate-on-limit threshold marks a key, so a mark dropped here
// would never return and the key would run to its limit. A policy saved
// enabled with auto-rotate keeps the mark when requested, the next rotation
// the request names, is 0, the stored NextRotation (a client saving back
// what it read) or the stored Deadline (a client that read the policy before
// the use marked the key): NextRotation stays due and Deadline stays the deadline
// rotation_required enforces, now plus the new interval when requested is 0
// and the interval changed, as the operator set a new schedule. Another
// requested time is the operator's own and replaces both; a policy that is
// disabled or does not auto-rotate drops the mark.
//
// A kept mark keeps the key version it was set for (ScheduledVersion): when a
// rotation has replaced that version and its bookkeeping is still open, the
// reconciliation must clear the mark, not rotate the new version for it.
func keepDueMark(old, rot *keypolicy.Rotation, requested int64, now time.Time) {
	if old == nil || old.Deadline == 0 || !rot.Enabled || !rot.AutoRotate {
		return
	}
	if requested != 0 && requested != old.NextRotation && requested != old.Deadline {
		return
	}
	rot.NextRotation, rot.Deadline = old.NextRotation, old.Deadline
	rot.ScheduledVersion = old.ScheduledVersion
	if requested == 0 && rot.IntervalSeconds != old.IntervalSeconds {
		rot.Deadline = rotationDeadline(now.Unix(), rot.IntervalSeconds)
	}
}

// checkRotationPolicy refuses a rotation policy the service cannot store or
// enforce. auto_rotate asks the rotation scheduler (RunKeyRotation) to rotate
// the key once its next rotation time passes, so it needs an enabled policy.
// retain_versions is applied only after a scheduled rotation, so without
// auto_rotate it is refused rather than stored and ignored.
func checkRotationPolicy(keyID string, p *transport.RotationPolicy) error {
	switch {
	case p.AutoRotate && !p.Enabled:
		return &InvalidKeyPolicyError{Field: "auto_rotate", Reason: "automatic rotation needs an enabled policy"}
	case p.RetainVersions < 0:
		return &InvalidKeyPolicyError{Field: "retain_versions", Reason: "negative"}
	case p.RetainVersions > 0 && !p.AutoRotate:
		return &UnenforceablePolicyError{KeyID: keyID, Field: "retain_versions", Reason: "versions are disabled only after a scheduled rotation; set auto_rotate, or disable them with DisableKeyVersion"}
	case p.IntervalSeconds < 0:
		return &InvalidKeyPolicyError{Field: "interval_seconds", Reason: "negative"}
	case p.IntervalSeconds > maxRotationIntervalSeconds:
		return &InvalidKeyPolicyError{Field: "interval_seconds", Reason: "longer than " + strconv.FormatInt(maxRotationIntervalSeconds, 10) + " seconds (100 years)"}
	case p.Enabled && p.IntervalSeconds == 0:
		return &InvalidKeyPolicyError{Field: "interval_seconds", Reason: "an enabled policy needs an interval"}
	case p.NextRotation < 0:
		return &InvalidKeyPolicyError{Field: "next_rotation", Reason: "negative"}
	}
	return nil
}

// GetKeyRotationPolicy returns a key's rotation policy, nil when it has
// none.
func (s *XKMSService) GetKeyRotationPolicy(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyRotationPolicyResponse, error) {
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil key rotation policy request"}
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	rec, err := s.loadPolicyRecord(ctx, k)
	if err != nil {
		return nil, err
	}
	return &transport.KeyRotationPolicyResponse{KeyID: k.keyID, Policy: rotationPolicyOf(rec.Rotation), Timestamp: time.Now().Unix()}, nil
}

// DeleteKeyRotationPolicy removes a key's rotation policy.
func (s *XKMSService) DeleteKeyRotationPolicy(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyManagementResponse, error) {
	return s.clearPolicyField(ctx, req, func(rec *keypolicy.Record) { rec.Rotation = nil })
}

// SetKeySafety sets a symmetric AEAD key's usage limits: the authenticated
// encryptions it may perform and the plaintext bytes it may encrypt, with
// the usage percentage it is reported at. NIST SP 800-38D §8.3 caps an
// AES-GCM key at 2^32 invocations with random IVs, so a higher operation
// limit is refused; RFC 8439 §4 bounds ChaCha20-Poly1305 far above any
// practical limit. Setting limits starts counting from zero. A key whose
// rotation policy sets auto_rotate is marked due for the rotation scheduler
// when its usage crosses RotateAtPercent (the critical level when 0), so it
// rotates before the limit refuses it (keypolicy.Record.Crossed).
func (s *XKMSService) SetKeySafety(ctx context.Context, req *transport.SetKeySafetyRequest) (*transport.KeyManagementResponse, error) {
	if err := requireIdentity(ctx, "set key safety"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil key safety request"}
	}
	switch {
	case req.MaxOperations == 0 && req.MaxBytes == 0:
		return nil, &InvalidKeyPolicyError{Field: "max_operations", Reason: "set max_operations, max_bytes or both"}
	case req.WarningPercent < 0 || req.WarningPercent > 100:
		return nil, &InvalidKeyPolicyError{Field: "warning_percent", Reason: "want 0 to 100"}
	case req.RotateAtPercent < 0 || req.RotateAtPercent > 100:
		return nil, &InvalidKeyPolicyError{Field: "rotate_at_percent", Reason: "want 0 to 100"}
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	algorithm := k.representative().SymmetricAlgorithm
	if !aeadKey(k) {
		return nil, &KeyKindError{KeyID: k.keyID, Operation: "usage limits", Reason: "usage limits apply to symmetric AEAD keys"}
	}
	if isAESGCM(algorithm) && req.MaxOperations > keypolicy.MaxGCMInvocations {
		return nil, &InvalidKeyPolicyError{Field: "max_operations", Reason: "over the 2^32 AES-GCM invocations NIST SP 800-38D §8.3 allows"}
	}
	if _, err := s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, _ time.Time) error {
		rec.Safety = &keypolicy.Safety{
			MaxOperations:   req.MaxOperations,
			MaxBytes:        req.MaxBytes,
			WarningPercent:  req.WarningPercent,
			RotateAtPercent: req.RotateAtPercent,
		}
		rec.Usage.RestartSafety()
		return nil
	}); err != nil {
		return nil, err
	}
	return &transport.KeyManagementResponse{KeyID: k.keyID, Timestamp: time.Now().Unix()}, nil
}

// isAESGCM reports whether algorithm is an AES-GCM variant.
func isAESGCM(algorithm types.SymmetricAlgorithm) bool {
	return algorithm == types.SymmetricAES128GCM || algorithm == types.SymmetricAES192GCM || algorithm == types.SymmetricAES256GCM
}

// ClearKeySafety removes a key's usage limits.
func (s *XKMSService) ClearKeySafety(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyManagementResponse, error) {
	return s.clearPolicyField(ctx, req, func(rec *keypolicy.Record) { rec.Safety = nil })
}

// clearPolicyField removes one part of a key's record.
func (s *XKMSService) clearPolicyField(ctx context.Context, req *transport.KeyManagementRequest, clear func(rec *keypolicy.Record)) (*transport.KeyManagementResponse, error) {
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil key management request"}
	}
	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	if _, err := s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, _ time.Time) error {
		clear(rec)
		return nil
	}); err != nil {
		return nil, err
	}
	return &transport.KeyManagementResponse{KeyID: k.keyID, Timestamp: time.Now().Unix()}, nil
}

// SafetyCheck returns the caller's tenant's keys at or past their warning
// threshold. It only reads.
func (s *XKMSService) SafetyCheck(ctx context.Context, req *transport.SafetyCheckRequest) (*transport.SafetyCheckResponse, error) {
	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil safety check request"}
	}
	items, err := s.safetyItems(ctx, scopedTenant)
	if err != nil {
		return nil, err
	}
	warnings := make([]transport.SafetyWarning, 0, len(items))
	for _, item := range items {
		if item.Status != "" {
			warnings = append(warnings, item)
		}
	}
	return &transport.SafetyCheckResponse{Warnings: warnings, Timestamp: time.Now().Unix()}, nil
}

// SafetyReport returns the usage of every key of the caller's tenant with
// usage limits, and how many are at warning and critical. It only reads.
// With a DEK status source wired, TotalDEKs counts the caller's live (not
// retired) data-encryption keyring versions, kept by go-qrdb; a caller go-qrdb
// denies dek:status gets the report with no DEKs, and any other source error
// fails the report. DEKsAtWarning and DEKsAtCritical stay zero: the keyring
// has no usage limits.
func (s *XKMSService) SafetyReport(ctx context.Context, req *transport.SafetyReportRequest) (*transport.SafetyReportResponse, error) {
	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil safety report request"}
	}
	if !safetyReportFormats[req.Format] {
		return nil, &InvalidKeyPolicyError{Field: "format", Reason: "want json, table or prometheus"}
	}
	items, err := s.safetyItems(ctx, scopedTenant)
	if err != nil {
		return nil, err
	}
	resp := &transport.SafetyReportResponse{AllItems: items, TotalKeys: int32(len(items)), Timestamp: time.Now().Unix()}
	for _, item := range items {
		switch item.Status {
		case keypolicy.LevelWarning:
			resp.KeysAtWarning++
		case keypolicy.LevelCritical, keypolicy.LevelExceeded:
			resp.KeysAtCritical++
		}
	}
	if src := s.dekStatus.load(); src != nil {
		status, err := src.TenantDEKStatus(ctx, &qrdbtransport.TenantDEKRequest{})
		var denied *qrdbsdk.PermissionDeniedError
		switch {
		case errors.As(err, &denied):
			// The caller may read its keys but not its keyring
			// (go-qrdb grants dek:status to Operator and Admin).
			return resp, nil
		case err != nil:
			return nil, fmt.Errorf("safety report: dek status: %w", err)
		}
		for _, v := range status.Versions {
			if v.RetiredAt == nil {
				resp.TotalDEKs++
			}
		}
	}
	return resp, nil
}

// safetyItems returns the usage of every key of tenantID with usage limits.
// Without a key-policy store no key has limits.
func (s *XKMSService) safetyItems(ctx context.Context, tenantID string) ([]transport.SafetyWarning, error) {
	store := s.keyPolicies.load()
	if store == nil {
		return []transport.SafetyWarning{}, nil
	}
	records, err := store.List(ctx, recordTenant(tenantID))
	if err != nil {
		return nil, err
	}
	versions := s.keyVersions.load()
	items := make([]transport.SafetyWarning, 0, len(records))
	for _, stored := range records {
		if stored.Safety == nil {
			continue
		}
		// As GetKeyMetadata does (keyMetadataAt), the usage is viewed at the
		// key's committed version: counters a rotation's lost policy update
		// left on an older version are not the current version's.
		view := *stored
		rec := &view
		if versions != nil {
			vr, found, err := versions.Load(ctx, recordTenant(tenantID), rec.Backend, rec.KeyID)
			if err != nil {
				return nil, err
			}
			if found {
				rec.Material(vr.Current)
			}
		}
		items = append(items, transport.SafetyWarning{
			Type:           "key",
			Path:           rec.Backend + "/" + rec.KeyID,
			UsagePercent:   rec.UsagePercent(),
			Status:         rec.Level(),
			OperationsUsed: rec.Usage.SafetyOperations(),
			BytesUsed:      rec.Usage.SafetyBytes(),
			MaxOperations:  rec.Safety.MaxOperations,
			MaxBytes:       rec.Safety.MaxBytes,
		})
	}
	return items, nil
}

// GetSupportedAlgorithms returns the key algorithms a backend can create
// and use, from its capabilities. Under FIPS 140-3 mode
// (crypto/fips140.Enabled) the algorithms outside the Go Cryptographic
// Module -- ChaCha20-Poly1305, XChaCha20-Poly1305 and X25519 -- are left out.
// HMAC needs the key's raw material in-process, so a hardware-backed backend
// offers none.
func (s *XKMSService) GetSupportedAlgorithms(ctx context.Context, req *transport.BackendRequest) (*transport.GetSupportedAlgorithmsResponse, error) {
	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil supported algorithms request"}
	}
	b, _, err := s.resolveTenantBackendWithName(req.Backend, scopedTenant)
	if err != nil {
		return nil, err
	}
	return &transport.GetSupportedAlgorithmsResponse{Algorithms: supportedAlgorithms(b.KeyProvider().Capabilities().KeyAlgorithms, fips140.Enabled())}, nil
}

// supportedAlgorithms lists the key algorithms a backend declares it
// generates and operates, without the non-approved ones when fipsMode is
// true. A declared shape the transport vocabulary has no name for is omitted.
func supportedAlgorithms(declared types.KeyAlgorithms, fipsMode bool) []transport.KeyAlgorithm {
	var algorithms []transport.KeyAlgorithm
	add := func(algorithm transport.KeyAlgorithm, ok bool) {
		if ok && (!fipsMode || !fipsUnapprovedKeyAlgorithms[algorithm]) {
			algorithms = append(algorithms, algorithm)
		}
	}
	for _, size := range declared.RSAKeySizes {
		add(lookup(rsaKeyAlgorithms, size))
	}
	for _, curve := range declared.ECDSACurves {
		add(lookup(ecdsaKeyAlgorithms, curve))
	}
	add(transport.KeyAlgorithmEd25519, declared.Ed25519)
	add(transport.KeyAlgorithmX25519, declared.X25519)
	for _, algorithm := range declared.Symmetric {
		add(lookup(symmetricKeyAlgorithms, algorithm))
	}
	for _, hash := range declared.HMAC {
		add(lookup(hmacKeyAlgorithms, hash))
	}
	return algorithms
}

// fipsUnapprovedKeyAlgorithms are the key algorithms FIPS 140-3 does not
// approve; GetSupportedAlgorithms omits them in FIPS mode.
var fipsUnapprovedKeyAlgorithms = map[transport.KeyAlgorithm]bool{
	transport.KeyAlgorithmChaCha20Poly1305:  true,
	transport.KeyAlgorithmXChaCha20Poly1305: true,
	transport.KeyAlgorithmX25519:            true,
}

// lookup returns the value of key in m and whether m has it.
func lookup[K comparable, V any](m map[K]V, key K) (V, bool) {
	value, ok := m[key]
	return value, ok
}

// BackendStatus reports a backend's type, capabilities and health: healthy
// when it lists its keys, unavailable when it cannot. The Backend contract
// carries no device, region or PCR bank, so those fields stay empty.
func (s *XKMSService) BackendStatus(ctx context.Context, req *transport.BackendRequest) (*transport.BackendStatusResponse, error) {
	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil backend status request"}
	}
	b, _, err := s.resolveTenantBackendWithName(req.Backend, scopedTenant)
	if err != nil {
		return nil, err
	}
	kp := b.KeyProvider()
	status := backendHealthy
	if _, err := b.ListKeys(ctx); err != nil {
		status = backendUnavailable
	}
	return &transport.BackendStatusResponse{
		BackendType:  string(kp.Type()),
		Status:       status,
		Capabilities: capabilitiesMap(kp.Capabilities()),
		Timestamp:    time.Now().Unix(),
	}, nil
}

// capabilitiesMap returns caps as a map from capability name to whether
// the backend has it.
func capabilitiesMap(caps types.Capabilities) map[string]bool {
	return map[string]bool{
		"keys":                 caps.Keys,
		"hardware_backed":      caps.HardwareBacked,
		"signing":              caps.Signing,
		"decryption":           caps.Decryption,
		"key_rotation":         caps.KeyRotation,
		"symmetric_encryption": caps.SymmetricEncryption,
		"sealing":              caps.Sealing,
		"import":               caps.Import,
		"export":               caps.Export,
		"key_agreement":        caps.KeyAgreement,
		"ecies":                caps.ECIES,
		"attestation":          caps.Attestation,
		"quantum_signing":      caps.QuantumSigning,
		"key_encapsulation":    caps.KeyEncapsulation,
	}
}

// BackendTest checks a backend end to end without changing it: it seals a
// random secret under the backend's default sealing key, unseals it and
// compares. The sealing key is the one Seal creates on its first use;
// BackendTest never creates it. A backend that cannot seal, a TPM2 backend,
// whose seal creates a sealed object, and a backend with no default sealing
// key yet are refused (BackendTestUnsupportedError). The seal and the unseal
// are admitted through the key's record like Seal and Unseal. A round trip
// that fails, or that the key's record refuses, is a response with Success
// false, not an error.
func (s *XKMSService) BackendTest(ctx context.Context, req *transport.BackendRequest) (*transport.BackendTestResponse, error) {
	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil backend test request"}
	}
	b, backendName, err := s.resolveTenantBackendWithName(req.Backend, scopedTenant)
	if err != nil {
		return nil, err
	}
	switch {
	case isTPM2Backend(b):
		return nil, &BackendTestUnsupportedError{Backend: backendName, Reason: "a TPM2 seal creates a sealed object"}
	case !b.CanSeal():
		return nil, &BackendTestUnsupportedError{Backend: backendName, Reason: "the backend cannot seal"}
	}

	start := time.Now()
	message, err := backendRoundTrip(ctx, s, b, backendName, scopedTenant)
	if err != nil {
		return nil, err
	}
	return &transport.BackendTestResponse{
		Success:    message == "",
		DurationMS: time.Since(start).Milliseconds(),
		Message:    message,
		Timestamp:  time.Now().Unix(),
	}, nil
}

// backendRoundTrip seals and unseals a random secret in b and returns why
// the round trip failed, or "" when it succeeded. The secret and its
// unsealed copy are wiped.
func backendRoundTrip(ctx context.Context, s *XKMSService, b Backend, backendName, tenantID string) (string, error) {
	// The key is resolved, never created: BackendTest needs only
	// backends:read, and provisioning a sealing key is a keystore write.
	k, _, err := s.sealingKey(ctx, b, backendName, tenantID, "", "", false)
	if errors.Is(err, ErrKeyNotFound) {
		return "", &BackendTestUnsupportedError{Backend: backendName, Reason: "the backend has no default sealing key yet; the first Seal creates it"}
	}
	if err != nil {
		return "sealing key: " + err.Error(), nil
	}
	var attrs *types.KeyAttributes
	if k != nil {
		// The probe is a real seal and unseal under the key, so it is
		// admitted like Seal and Unseal: a disabled, revoked or restricted
		// key fails it, and the seal counts toward the key's usage limits.
		if err := s.admitKey(ctx, k, keypolicy.OpEncrypt, backendTestSize); err != nil {
			return "seal: " + err.Error(), nil
		}
		if err := s.admitKey(ctx, k, keypolicy.OpDecrypt); err != nil {
			return "unseal: " + err.Error(), nil
		}
		cur, err := k.current()
		if err != nil {
			return "sealing key: " + err.Error(), nil
		}
		attrs = cur.attrs
	}

	secret := make([]byte, backendTestSize)
	defer secure.Wipe(secret)
	if _, err := rand.Read(secret); err != nil {
		return "random: " + err.Error(), nil
	}
	sealed, err := b.Seal(ctx, secret, &types.SealOptions{KeyAttributes: attrs})
	if err != nil {
		return "seal: " + err.Error(), nil
	}
	opened, err := b.Unseal(ctx, sealed, &types.UnsealOptions{KeyAttributes: attrs})
	if err != nil {
		return "unseal: " + err.Error(), nil
	}
	defer secure.Wipe(opened)
	if subtle.ConstantTimeCompare(secret, opened) != 1 {
		return "unseal returned different data", nil
	}
	return "", nil
}

// keyRotated restarts a rotated key's usage limits, which bound one key's
// material, and moves its next scheduled rotation on by an interval. A key
// with neither keeps its record as it is.
func (s *XKMSService) keyRotated(ctx context.Context, k *versionedKey) error {
	if s.keyPolicies.load() == nil {
		return nil
	}
	rec, err := s.loadPolicyRecord(ctx, k)
	if err != nil || (rec.Safety == nil && rec.Rotation == nil && rec.Usage.Uses == 0) {
		return err
	}
	_, err = s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, now time.Time) error {
		// Reconciliation is idempotent against the committed version: the
		// counters move to it only if nothing has already moved them there
		// (Material never zeroes the counters of the version they count,
		// see admitKey), and a record already past it is left alone.
		if rec.Usage.Version >= k.record.Current {
			return nil
		}
		rec.Material(k.record.Current)
		rotationReconciled(rec, k.record.Current, versionCreatedAt(k, now))
		return nil
	})
	return err
}

// rotationReconciled moves the next scheduled rotation of a record whose
// counters just moved to key version version to one interval after
// rotatedAt, when that version was created. A schedule already set for that
// version or a later one -- a policy installed after the rotation -- is its
// own and is left as it is.
func rotationReconciled(rec *keypolicy.Record, version uint32, rotatedAt time.Time) {
	r := rec.Rotation
	if r == nil || !r.Enabled || r.ScheduledVersion >= version {
		return
	}
	r.NextRotation = rotationDeadline(rotatedAt.Unix(), r.IntervalSeconds)
	r.ScheduledVersion = version
	r.SkippedUntil = 0
	r.Deadline = 0
}

// maxRotationIntervalSeconds bounds a rotation policy's interval at 100
// years, so a next rotation time an interval after any real time stays
// representable.
const maxRotationIntervalSeconds = 100 * 365 * 24 * 60 * 60

// rotationDeadline is the rotation time interval seconds after from. A sum
// past the int64 range, which only a record stored before the interval was
// bounded can ask for, saturates: the key is never due, rather than wrapping
// into the past and being due on every tick.
func rotationDeadline(from, interval int64) int64 {
	if interval > 0 && from > math.MaxInt64-interval {
		return math.MaxInt64
	}
	return from + interval
}

// versionCreatedAt is when k's current version was created, or now when the
// record does not say (version 1 of a key first rotated before versions
// carried a creation time). A reconciliation deferred to a later use
// schedules from the rotation, not from that use.
func versionCreatedAt(k *versionedKey, now time.Time) time.Time {
	if k.record == nil {
		return now
	}
	v, err := k.record.Version(k.record.Current)
	if err != nil || v.CreatedAt.IsZero() {
		return now
	}
	return v.CreatedAt
}

// currentVersionOf is k's current version, 1 for a key without a version
// record.
func currentVersionOf(k *versionedKey) uint32 {
	if k.record == nil || k.record.Current == 0 {
		return 1
	}
	return k.record.Current
}

// errRotationNotDue refuses a scheduled rotation of a key that is no longer
// due when it is judged under the key's claim.
var errRotationNotDue = errors.New("keystore: key rotation not due")

// rotationDue reports whether rec asks the rotation scheduler to rotate its
// key at now: an enabled key whose enabled policy sets auto_rotate and whose
// next rotation time has passed, unless the scheduler skipped it and its
// time to be judged again (SkippedUntil) has not come. A policy without
// auto_rotate, as every policy stored before the scheduler, is never
// rotated by it. A key whose whole-key deletion is unresolved is not due
// either, live claim or not: admission refuses it until the deletion
// settles or an operator recovers it (deletionUnresolved).
func rotationDue(rec *keypolicy.Record, now time.Time) bool {
	r := rec.Rotation
	return r != nil && r.Enabled && r.AutoRotate && r.NextRotation <= now.Unix() && r.SkippedUntil <= now.Unix() &&
		rec.EffectiveStatus() == keypolicy.StatusEnabled && !deletionUnresolved(rec)
}

// deletionUnresolved reports whether rec carries the claim of a whole-key
// deletion, live or expired. The key material may be partly gone, so the
// key is not used, and the scheduler neither rotates it nor writes the
// record, which would clear an expired claim and bring the key back.
func deletionUnresolved(rec *keypolicy.Record) bool {
	return rec.Deleting && rec.DeletingVersion == 0
}

// rotationBookkeepingOpen reports whether the bookkeeping of k's last
// rotation is still to do: the usage counters, and with them the rotation
// schedule, have not moved to the current version. keyRotated logs such a
// failure and leaves it to the next use (admitKey); a key never used is
// open only once it is past version 1, as admitKey judges it.
func rotationBookkeepingOpen(rec *keypolicy.Record, k *versionedKey) bool {
	counted := rec.Usage.Version
	return counted < k.record.Current && (counted != 0 || k.record.Current > 1)
}

// settleRotation finishes the bookkeeping k's last rotation left open, then
// reports whether k is due for a scheduled rotation at now. Without the
// first step a rotation whose bookkeeping failed would leave the next
// rotation time in the past, and every tick would rotate the key again.
// keyRotated is safe to repeat: it moves nothing a use or another node has
// already moved.
// settleRotation finishes the bookkeeping k's last rotation left open, then
// reports whether k is due for a scheduled rotation at now, with the policy
// record it judged. Without the first step a rotation whose bookkeeping
// failed would leave the next rotation time in the past, and every tick
// would rotate the key again. keyRotated is safe to repeat: it moves
// nothing a use or another node has already moved.
func (s *XKMSService) settleRotation(ctx context.Context, k *versionedKey, now time.Time) (*keypolicy.Record, bool, error) {
	rec, err := s.loadPolicyRecord(ctx, k)
	if err != nil {
		return nil, false, err
	}
	// Checked before the bookkeeping, whose write would clear an expired
	// deletion claim; rotateKey runs this again under the key's claim.
	if deletionUnresolved(rec) {
		return rec, false, nil
	}
	if rotationBookkeepingOpen(rec, k) {
		if err := s.keyRotated(ctx, k); err != nil {
			return nil, false, err
		}
		if rec, err = s.loadPolicyRecord(ctx, k); err != nil {
			return nil, false, err
		}
	}
	return rec, rotationDue(rec, now), nil
}

// rotateIfDue rotates keyID in tenant on backendName if its policy asks for a
// scheduled rotation at now, and reports whether it did. It reads the key
// again, finishes any open bookkeeping and judges the key; then rotateKey
// judges it once more while it holds the key's claim, so a node that
// rotated the key in between, here or elsewhere, is seen and the key is not
// rotated twice for one due date.
func (s *XKMSService) rotateIfDue(ctx context.Context, tenant, backendName, keyID string, now time.Time) (bool, error) {
	done, err := s.rotateVersionIfDue(ctx, tenant, backendName, keyID, now)
	return done.version != 0, err
}

// scheduledRotation is the outcome of one due key's scheduled rotation.
type scheduledRotation struct {
	// version is the version the rotation created, 0 when it rotated
	// nothing.
	version uint32

	// disabled are the versions the rotation's policy no longer retains,
	// disabled in the same write that committed version.
	disabled []uint32

	// skipped is the reason the key was skipped and not rotated (see
	// RotateScopeKeys), "" when it was not.
	skipped string

	// settled, returned with an error, is whether another node or a person
	// had settled the key and the error is only what this node then failed
	// to clean up: the key is not left due.
	settled bool
}

// skipScheduledRotation sets the time the scheduler judges k again, a due
// key it skips, one interval from now, so the key is not judged on every
// tick. Its next rotation time is left as it is: it is the deadline that
// rotation_required enforces (keypolicy.Record), and a skip must not make
// an overdue key usable again or move its deadline on (#3383). It reports
// whether it set it: a key no longer due, skipped or rotated elsewhere, is
// left as it is.
func (s *XKMSService) skipScheduledRotation(ctx context.Context, k *versionedKey, now time.Time) (bool, error) {
	_, err := s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, _ time.Time) error {
		if !rotationDue(rec, now) {
			return errRotationNotDue
		}
		rec.Rotation.SkippedUntil = rotationDeadline(now.Unix(), rec.Rotation.IntervalSeconds)
		return nil
	})
	if errors.Is(err, errRotationNotDue) {
		return false, nil
	}
	return err == nil, err
}

// rotateVersionIfDue is rotateIfDue, returning the version the rotation
// created and the versions it disabled. The versions beyond the policy's
// retain_versions are disabled in the write that commits the new version,
// by the policy the key was judged due under: the window is the one this
// rotation made, whatever rotation follows, and it is never left half
// applied.
func (s *XKMSService) rotateVersionIfDue(ctx context.Context, tenant, backendName, keyID string, now time.Time) (scheduledRotation, error) {
	var done scheduledRotation
	b, resolvedName, err := s.resolveTenantBackendWithName(backendName, tenant)
	if err != nil {
		return done, err
	}
	k, err := s.resolveKeyOf(ctx, b, resolvedName, keyID, recordTenant(tenant))
	if err != nil {
		return done, err
	}
	_, due, err := s.settleRotation(ctx, k, now)
	if err != nil || !due {
		return done, err
	}
	if s.rotationJudged != nil {
		s.rotationJudged(keyID)
	}
	// A key another subsystem names exactly, or one with a certificate,
	// which stays on the version it certifies, is skipped with the reason
	// RotateScopeKeys gives: a new version would not be used, and retention
	// could disable the version the certificate holds. The certificates are
	// read before the rotation, so a failure to read them leaves the key
	// unrotated.
	reason, skip := pinnedKeyReason(b, keyID)
	if !skip {
		certified, err := certifiedKeys(ctx, b)
		if err != nil {
			return done, err
		}
		if _, ok := certified[keyID]; ok {
			reason, skip = SkipReasonCertificate, true
		}
	}
	if skip {
		skipped, err := s.skipScheduledRotation(ctx, k, now)
		if err != nil || !skipped {
			return done, err
		}
		done.skipped = reason
		return done, nil
	}
	// policy is the rotation policy the key was judged due under, while the
	// rotation holds the key's claim; retain applies it to the record the
	// rotation commits.
	var policy *keypolicy.Rotation
	when := func(ctx context.Context, k *versionedKey) error {
		rec, due, err := s.settleRotation(ctx, k, now)
		if err != nil {
			return err
		}
		if !due {
			return errRotationNotDue
		}
		policy = rec.Rotation
		return nil
	}
	//
	// The rotation and the versions it disables are audited before the
	// write that commits them, and a failure to record either aborts the
	// write: the change is made only once its audit is recorded, so no
	// committed rotation or disable is left without one for a later tick
	// that would see the moved schedule and nothing to retry (#3383). A
	// write that then fails is recorded too: by rotateScheduled's failure
	// event, or, when another rotation recorded first, by a failure event
	// here.
	gated := false
	retain := func(rec *keyversion.Record, next uint32) error {
		done.disabled = versionsBeyond(rec, policy, next)
		for _, n := range done.disabled {
			if _, err := rec.SetState(n, keyversion.StateDisabled); err != nil {
				return err
			}
		}
		if err := s.auditScheduledRotation(ctx, tenant, backendName, keyID, next, done.disabled); err != nil {
			return err
		}
		gated = true
		return nil
	}
	rotated, err := s.rotateKeyAt(ctx, b, resolvedName, keyID, when, retain, now)
	// Not due under the claim, a rotation elsewhere holding the claim or
	// recording first, or a key disabled since it was judged: another node
	// or a person has acted, which is not a failure of this one.
	// rotateKeyAt joins such a refusal with any failure to release the
	// claim or remove an unrecorded key, which is still returned, and
	// recorded by rotateScheduled's failure event.
	if err != nil {
		failure := withoutRotationSkips(err)
		if failure != nil {
			return scheduledRotation{settled: matchesRotationSkip(err)}, failure
		}
		if gated {
			return scheduledRotation{}, s.auditScheduler(ctx, auditActionScheduledRotation, tenant, backendName, keyID, err, nil)
		}
		return scheduledRotation{}, nil
	}
	done.version = rotated.version
	return done, nil
}

// withoutRotationSkips returns err without the members that only report a
// scheduled rotation skipped because another node or a person acted
// (rotationSkip), or nil when nothing else is left. errors.Is and errors.As
// match any member of a joined error, so err is taken apart rather than
// judged whole: a skip joined with a failed claim release or key removal
// keeps the failure.
func withoutRotationSkips(err error) error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var rest []error
		for _, member := range joined.Unwrap() {
			if member = withoutRotationSkips(member); member != nil {
				rest = append(rest, member)
			}
		}
		return errors.Join(rest...)
	}
	if err == nil || rotationSkip(err) {
		return nil
	}
	return err
}

// rotationSkip reports whether err, an error that joins no others along its
// chain, is a skip (matchesRotationSkip).
func rotationSkip(err error) bool {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if _, ok := e.(interface{ Unwrap() []error }); ok {
			return false
		}
	}
	return matchesRotationSkip(err)
}

// matchesRotationSkip reports whether err or any error it wraps or joins is
// a skip: the key not due under its claim, a rotation elsewhere holding the
// claim or recording first, the key no longer enabled, or a deletion that has
// claimed or removed it. A version whose backend key is missing
// (KeyVersionMissingError) is a failure.
func matchesRotationSkip(err error) bool {
	var conflict *keyversion.VersionConflictError
	var unavailable *keypolicy.KeyUnavailableError
	return errors.Is(err, errRotationNotDue) || errors.As(err, &conflict) || errors.As(err, &unavailable) ||
		errors.Is(err, ErrKeyDeletionInProgress) || errors.Is(err, errKeyGoneBeforeRotation)
}

// keyMetadataOf returns the metadata of k with its record rec.
func keyMetadataOf(k *versionedKey, rec *keypolicy.Record) *transport.KeyMetadata {
	attrs := k.representative()
	return &transport.KeyMetadata{
		KeyID:          k.keyID,
		Name:           rec.DisplayName,
		Description:    rec.Description,
		Algorithm:      keyAlgorithmOf(attrs),
		Status:         keyStatusOf[rec.EffectiveStatus()],
		Usage:          keyUsagesOf(attrs),
		Version:        uint64(k.record.Current),
		Exportable:     attrs.Exportable,
		CreatedAt:      rec.CreatedAt,
		UpdatedAt:      rec.UpdatedAt,
		LastUsedAt:     rec.LastUsedAt,
		DeletionDate:   rec.DeletionDate,
		RotationPolicy: rotationPolicyOf(rec.Rotation),
		Tags:           rec.Tags,
		Owner:          rec.Owner,
		UsageStats:     keyUsageStatsOf(rec),

		DeletionProtection: rec.DeletionProtection,
	}
}

// keyUsageStatsOf reports a record's usage counters and safety level.
func keyUsageStatsOf(rec *keypolicy.Record) *transport.KeyUsageStats {
	stats := &transport.KeyUsageStats{
		Uses:             rec.Usage.Uses,
		SafetyOperations: rec.Usage.SafetyOperations(),
		Bytes:            rec.Usage.Bytes,
		SafetyLevel:      rec.Level(),
		UsagePercent:     rec.UsagePercent(),
	}
	if len(rec.OperationCounts) > 0 {
		stats.Operations = make(map[string]uint64, len(rec.OperationCounts))
		for op, n := range rec.OperationCounts {
			stats.Operations[string(op)] = n
		}
	}
	return stats
}

// keyPolicyOf returns p as the policy of keyID, nil when p is.
func keyPolicyOf(keyID string, p *keypolicy.Policy) *transport.KeyPolicy {
	if p == nil {
		return nil
	}
	operations := make([]transport.KeyUsage, len(p.AllowedOperations))
	for i, op := range p.AllowedOperations {
		operations[i] = transport.KeyUsage(op)
	}
	return &transport.KeyPolicy{
		KeyID:             keyID,
		Version:           p.Version,
		AllowedOperations: operations,
		AllowedPrincipals: p.AllowedPrincipals,
		DeniedPrincipals:  p.DeniedPrincipals,
		ExpiresAt:         p.ExpiresAt,
		RotationRequired:  p.RotationRequired,
		MaxUsageCount:     p.MaxUsageCount,
		UpdatedAt:         p.UpdatedAt,
	}
}

// rotationPolicyOf returns r as a response's rotation policy, nil when r is.
func rotationPolicyOf(r *keypolicy.Rotation) *transport.RotationPolicy {
	if r == nil {
		return nil
	}
	return &transport.RotationPolicy{
		Enabled:         r.Enabled,
		IntervalSeconds: r.IntervalSeconds,
		NextRotation:    r.NextRotation,
		AutoRotate:      r.AutoRotate,
		RetainVersions:  r.RetainVersions,
	}
}

// keyAlgorithmOf returns the algorithm of a key with attrs, "" for one a
// response has no name for.
func keyAlgorithmOf(attrs *types.KeyAttributes) transport.KeyAlgorithm {
	switch {
	case attrs.KeyType == types.KeyTypeHMAC:
		return hmacKeyAlgorithms[attrs.Hash]
	case attrs.IsSymmetric():
		return symmetricKeyAlgorithms[attrs.SymmetricAlgorithm]
	case attrs.X25519Attributes != nil:
		return transport.KeyAlgorithmX25519
	case attrs.KeyAlgorithm == x509.RSA && attrs.RSAAttributes != nil:
		return rsaKeyAlgorithms[attrs.RSAAttributes.KeySize]
	case attrs.KeyAlgorithm == x509.ECDSA && attrs.ECCAttributes != nil:
		return ecdsaKeyAlgorithms[types.CurveName(attrs.ECCAttributes.Curve)]
	case attrs.KeyAlgorithm == x509.Ed25519:
		return transport.KeyAlgorithmEd25519
	}
	return ""
}

// keyUsagesOf returns the uses of a key with attrs.
func keyUsagesOf(attrs *types.KeyAttributes) []transport.KeyUsage {
	switch {
	case attrs.KeyType == types.KeyTypeHMAC:
		return []transport.KeyUsage{transport.KeyUsageGenerateMAC, transport.KeyUsageVerifyMAC}
	case attrs.IsSymmetric():
		return []transport.KeyUsage{transport.KeyUsageEncrypt, transport.KeyUsageDecrypt, transport.KeyUsageWrapKey}
	case attrs.X25519Attributes != nil:
		return []transport.KeyUsage{transport.KeyUsageDeriveKey}
	}
	return asymmetricUsages[attrs.KeyAlgorithm]
}
