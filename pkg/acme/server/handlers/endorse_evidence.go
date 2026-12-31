// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	endorse01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/endorse-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// EndorseEvidence verifies the hardware evidence an endorse-01 answer carries
// (go-xkms#2819). Formats holds the evidence formats a device may answer in;
// only a format whose roots are of purpose hardware-root is accepted. It is
// the server's registry: finalization of a device-attest-01 order is judged by
// it too when that challenge is not offered. Roots
// is the trust store the hardware-root anchors are read from.
type EndorseEvidence struct {
	Formats *format.Registry
	Roots   truststore.PurposeLister
}

// ErrEndorseEvidence is the error every refused endorse-01 evidence answer
// matches.
var ErrEndorseEvidence = errors.New("endorse-01 evidence refused")

// EndorseEvidenceError is a refused endorse-01 evidence answer. Reason is
// fixed text safe to return to the client; Err carries the detail for the
// log and the audit record.
type EndorseEvidenceError struct {
	Reason string
	Err    error
}

func (e *EndorseEvidenceError) Error() string {
	if e.Err == nil {
		return "endorse-01 evidence refused: " + e.Reason
	}
	return fmt.Sprintf("endorse-01 evidence refused: %s: %v", e.Reason, e.Err)
}

func (e *EndorseEvidenceError) Unwrap() error { return e.Err }

// Is makes every EndorseEvidenceError match ErrEndorseEvidence.
func (e *EndorseEvidenceError) Is(target error) bool { return target == ErrEndorseEvidence }

func evidenceRefused(reason string, err error) error {
	return &EndorseEvidenceError{Reason: reason, Err: err}
}

// endorseEvidenceRecord is what a verified evidence answer proved, for the
// audit record.
type endorseEvidenceRecord struct {
	format     string
	hardwareID string
	bindingID  string
	required   bool
}

// policy names whether the tenant demanded the evidence.
func (r *endorseEvidenceRecord) policy() string {
	if r.required {
		return evidenceRequired
	}
	return evidenceOptional
}

// endorseAuditDetails is the detail map of a successful attestation
// challenge's audit event; an endorse-01 answer with evidence adds the
// format, the device, the factory record it matched and whether the tenant
// demanded evidence, and one accepted without says that none was required and
// names the factory record the account's binding is, when it has one.
func endorseAuditDetails(challengeType string, ev *endorseEvidenceRecord, binding *entities.ExternalAccountBinding) map[string]interface{} {
	details := map[string]interface{}{"challenge_type": challengeType}
	if ev != nil {
		details["evidence_format"] = ev.format
		details["hardware_id"] = ev.hardwareID
		details[auditFactoryRecord] = ev.bindingID
		details[auditEvidencePolicy] = ev.policy()
	} else if IsEndorseChallengeType(challengeType) {
		details[auditHardwareEvidence] = evidenceNotRequired
		if binding != nil {
			details[auditFactoryRecord] = binding.ID
		}
	}
	return details
}

// The audit detail that tells how the hardware evidence of an endorse-01
// certificate stands, and its two values.
const (
	auditHardwareEvidence = "hardware_evidence"
	evidenceVerified      = "verified"
	evidenceNotRequired   = "not required"
)

// The audit details of the factory record the answer was validated under, and,
// for verified evidence, of the tenant's policy at the time with its two
// values. The policy is told
// apart from the outcome, since a tenant that waives the evidence can still be
// sent some.
const (
	auditFactoryRecord  = "factory_record"
	auditEvidencePolicy = "evidence_policy"
	evidenceRequired    = "required"
	evidenceOptional    = "optional"
)

// recordEndorseEvidence keeps on a validated endorse-01 challenge, for the
// certificate's audit record, the factory record it was validated under, and
// which evidence was verified with it under which policy. An answer without
// evidence (a nil ev) keeps the record of binding alone, nil when the operator
// waived the binding too.
func recordEndorseEvidence(challenge *entities.ACMEChallenge, ev *endorseEvidenceRecord, binding *entities.ExternalAccountBinding) {
	attestation := challenge.DeviceAttestation
	if attestation == nil {
		return
	}
	if ev != nil {
		attestation.EvidenceFormat = ev.format
		attestation.EvidencePolicy = ev.policy()
		attestation.FactoryRecord = ev.bindingID
	} else if binding != nil {
		attestation.FactoryRecord = binding.ID
	}
}

// endorseCertificateDetails is what the audit record of an endorse-01
// certificate says about hardware evidence: the verified format with the
// policy it was judged under, or that none was required, and in both cases the
// factory record of the challenge. A challenge that recorded no verified
// evidence reads as "not required", whatever factory record it names, so a
// certificate is never recorded as rooted in hardware without it.
func endorseCertificateDetails(validated *validatedAttestations) map[string]interface{} {
	details := map[string]interface{}{auditHardwareEvidence: evidenceNotRequired}
	if validated == nil {
		return details
	}
	var verified *entities.DeviceAttestation
	for _, challenge := range validated.challenges[common.ChallengeTypeEndorse01] {
		attestation := challenge.DeviceAttestation
		if attestation == nil {
			return details
		}
		if attestation.EvidenceFormat == "" {
			if attestation.FactoryRecord != "" {
				details[auditFactoryRecord] = attestation.FactoryRecord
			}
			return details
		}
		verified = attestation
	}
	if verified == nil {
		return details
	}
	return map[string]interface{}{
		auditHardwareEvidence: evidenceVerified,
		"evidence_format":     verified.EvidenceFormat,
		auditEvidencePolicy:   verified.EvidencePolicy,
		auditFactoryRecord:    verified.FactoryRecord,
	}
}

// errAuthorizationContended reports that a challenge was changed in storage
// since it was read, so nothing was written over it.
var errAuthorizationContended = errors.New("the authorization was changed by another request")

// errChallengeGone reports an authorization that no longer holds the challenge.
var errChallengeGone = errors.New("the authorization does not hold the challenge")

type authorizationDAO = qrdbsdk.GenericDAO[*entities.ACMEAuthorization]

// authorizationSnapshot copies authz as it was read, for the comparison a
// write of its challenges is guarded by.
func authorizationSnapshot(authz *entities.ACMEAuthorization) *entities.ACMEAuthorization {
	snapshot := *authz
	snapshot.Challenges = slices.Clone(authz.Challenges)
	return &snapshot
}

// maxAuthorizationSwaps bounds how often a change of one challenge is applied
// again because another request changed the authorization in between.
const maxAuthorizationSwaps = 32

// updateChallenge applies change to one challenge of a stored authorization.
// An authorization is one record its challenges share, so change is applied to
// what storage holds now and written only while storage still holds that; when
// it moved on, change runs again on the newer record. An error from change
// ends the update with nothing written.
func updateChallenge(ctx context.Context, dao authorizationDAO, authzID, challengeID uint64, change func(*entities.ACMEAuthorization, *entities.ACMEChallenge) error) error {
	for range maxAuthorizationSwaps {
		stored, err := dao.Get(ctx, authzID)
		if err != nil {
			return err
		}
		next := authorizationSnapshot(stored)
		i := slices.IndexFunc(next.Challenges, func(c entities.ACMEChallenge) bool { return c.ID == challengeID })
		if i < 0 {
			return errChallengeGone
		}
		if err := change(next, &next.Challenges[i]); err != nil {
			return err
		}
		swapped, err := dao.CompareAndSwap(ctx, stored, next)
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
	}
	return errAuthorizationContended
}

// stillPending reports whether stored is the pending challenge a request read:
// no other answer claimed it and no other activation started on it since.
func stillPending(stored, read *entities.ACMEChallenge) bool {
	return stored.Status == common.StatusPending &&
		stored.Nonce == read.Nonce &&
		stored.EKActivationID == read.EKActivationID
}

// The lifetime of a claim on an endorse-01 challenge, and the part of it an
// answer may spend on verifying its evidence. The second is well below the
// first, so a claim does not lapse while its answer is still worked on.
const (
	endorseClaimLifetime = 5 * time.Minute
	endorseEvidenceTime  = 2 * time.Minute
)

func newClaimExpiry() string {
	return time.Now().Add(endorseClaimLifetime).UTC().Format(time.RFC3339Nano)
}

// claimChallenge moves the pending challenge a request read to processing and
// takes its nonce out of storage in one step. It returns the nonce, which no
// other answer can be given. An answer that comes second gets
// errAuthorizationContended.
func claimChallenge(ctx context.Context, dao authorizationDAO, authzID uint64, challenge *entities.ACMEChallenge) (string, error) {
	read := *challenge
	err := updateChallenge(ctx, dao, authzID, read.ID, func(_ *entities.ACMEAuthorization, stored *entities.ACMEChallenge) error {
		if !stillPending(stored, &read) {
			return errAuthorizationContended
		}
		stored.Status = common.StatusProcessing
		stored.Nonce = ""
		if IsEndorseChallengeType(stored.Type) {
			stored.ClaimExpires = newClaimExpiry()
		}
		*challenge = *stored
		return nil
	})
	if err != nil {
		return "", err
	}
	return read.Nonce, nil
}

// completeChallenge stores the outcome of the challenge this request claimed,
// and the authorization status that follows from it. The first outcome decides
// the authorization (RFC 8555 section 7.1.6): a sibling that ends later keeps
// its own result and leaves the authorization as it is. An outcome that comes
// after the claim lapsed and the challenge was reopened is not stored.
func completeChallenge(ctx context.Context, dao authorizationDAO, authzID uint64, challenge *entities.ACMEChallenge) error {
	claim := challenge.ClaimExpires
	challenge.ClaimExpires = ""
	return updateChallenge(ctx, dao, authzID, challenge.ID, func(authz *entities.ACMEAuthorization, stored *entities.ACMEChallenge) error {
		if !holdsClaim(stored, claim) {
			return errAuthorizationContended
		}
		*stored = *challenge
		if authz.Status != common.StatusPending && authz.Status != common.StatusProcessing {
			return nil
		}
		authz.Status = challenge.Status
		authz.Expires = ""
		if challenge.Status == common.StatusValid {
			authz.Expires = time.Now().Add(90 * 24 * time.Hour).Format(time.RFC3339)
		}
		return nil
	})
}

// holdsClaim reports whether stored is still under the claim that was given
// the expiry claim.
func holdsClaim(stored *entities.ACMEChallenge, claim string) bool {
	return stored.Status == common.StatusProcessing && stored.ClaimExpires == claim
}

// reopen puts a claimed endorse-01 challenge back to pending under nonce. The
// activation of the answer that claimed it is over, so the challenge names none
// and the device can start another at once.
func reopen(stored *entities.ACMEChallenge, nonce string) {
	stored.Status = common.StatusPending
	stored.Nonce = nonce
	stored.ClaimExpires = ""
	stored.EKActivationID = ""
	stored.EKActivationExpires = ""
}

// reopenEndorseChallenge puts the challenge this request claimed back to
// pending. The claim spent its nonce, so a challenge that had one gets a new
// one.
func reopenEndorseChallenge(ctx context.Context, dao authorizationDAO, authzID uint64, claimed *entities.ACMEChallenge, withNonce bool) error {
	nonce := ""
	if withNonce {
		var err error
		if nonce, err = endorse01.NewNonce(); err != nil {
			return err
		}
	}
	return updateChallenge(ctx, dao, authzID, claimed.ID, func(_ *entities.ACMEAuthorization, stored *entities.ACMEChallenge) error {
		if !holdsClaim(stored, claimed.ClaimExpires) {
			return errAuthorizationContended
		}
		reopen(stored, nonce)
		return nil
	})
}

// releaseLapsedClaim puts an endorse-01 challenge whose claim lapsed back to
// pending with a new nonce: the answer that claimed it ended with no outcome
// stored. A claim that has not lapsed is left alone. One stored without an
// expiry gets one now, so it lapses too.
func releaseLapsedClaim(ctx context.Context, dao authorizationDAO, authzID, challengeID uint64) error {
	nonce, err := endorse01.NewNonce()
	if err != nil {
		return err
	}
	err = updateChallenge(ctx, dao, authzID, challengeID, func(_ *entities.ACMEAuthorization, stored *entities.ACMEChallenge) error {
		if stored.Status != common.StatusProcessing {
			return errAuthorizationContended
		}
		expires, err := time.Parse(time.RFC3339Nano, stored.ClaimExpires)
		if err != nil {
			stored.ClaimExpires = newClaimExpiry()
			return nil
		}
		if time.Now().Before(expires) {
			return errAuthorizationContended
		}
		reopen(stored, nonce)
		return nil
	})
	if errors.Is(err, errAuthorizationContended) {
		return nil
	}
	return err
}

// writeStoredChallenge answers with the challenge as storage holds it now.
func (s *RestService) writeStoredChallenge(ctx context.Context, w http.ResponseWriter, dao authorizationDAO, authzID, challengeID uint64) {
	current, err := dao.Get(ctx, authzID)
	if err != nil {
		writeError(w, common.ServerInternal("Failed to retrieve authorization"))
		return
	}
	for i := range current.Challenges {
		if current.Challenges[i].ID == challengeID {
			s.writeChallengeResponse(w, &current.Challenges[i])
			return
		}
	}
	writeError(w, common.MalformedError("Challenge not found", nil))
}

// errTenantUnresolved is the cause of a refusal when an account names a
// tenant whose settings cannot be read.
var errTenantUnresolved = errors.New("the account's tenant cannot be resolved")

// endorseEvidenceRequired reports whether endorse-01 requires hardware
// evidence of account: always, unless the account's tenant waives it
// (WaiveEndorseEvidence). An account with no tenant has no such setting, so it
// is required. An account naming a tenant the server has no record of, or a
// server with no tenant store, is refused: its setting is unknown, and
// skipping the check would let it pass without evidence.
func (s *RestService) endorseEvidenceRequired(ctx context.Context, account *entities.ACMEAccount) (bool, error) {
	if account == nil || account.TenantID == "" {
		return true, nil
	}
	tenantDAO := s.tenants
	if tenantDAO == nil {
		tenantFactory, ok := s.storageFactory.(storage.TenantAwareFactory)
		if !ok {
			return false, fmt.Errorf("tenant %q: no tenant store: %w", account.TenantID, errTenantUnresolved)
		}
		var err error
		tenantDAO, err = tenantFactory.TenantDAO()
		if err != nil {
			return false, fmt.Errorf("tenant settings: %w", err)
		}
	}
	tenant, err := tenantDAO.Get(ctx, entities.StringToEntityID(account.TenantID))
	if err != nil {
		if qrdbsdk.IsDAONotFound(err) || errors.Is(err, ErrTenantNotFound) {
			return false, fmt.Errorf("tenant %q: %w", account.TenantID, errTenantUnresolved)
		}
		return false, fmt.Errorf("tenant settings: %w", err)
	}
	if tenant == nil {
		return false, fmt.Errorf("tenant %q: %w", account.TenantID, errTenantUnresolved)
	}
	return tenant.Settings == nil || !tenant.Settings.WaiveEndorseEvidence, nil
}

// endorseEvidenceBinding resolves the External Account Binding of account
// for an evidence-carrying endorse-01 answer when the operator waived EAB.
// The binding is validated exactly as a required one would be: in use, bound
// to this account, of purpose endorse-01 and naming identifier.
func (s *RestService) endorseEvidenceBinding(ctx context.Context, account *entities.ACMEAccount, identifier string) (*entities.ExternalAccountBinding, error) {
	auth, err := newEndorseValidator(newBindingLookup(s.storageFactory), true, s.endorseDeviceIDMetaKey).ValidateEndorseAuthorization(ctx, account, identifier)
	if err != nil {
		return nil, err
	}
	return auth.Binding, nil
}

// checkEndorseEvidence applies go-xkms#2819 to an endorse-01 answer. With no
// evidence it refuses, unless the account's tenant waives the evidence: the
// binding and the EK activation then decide alone. Evidence, when present,
// is checked whether or not it is required: it must vouch for identifier,
// must verify under a hardware-root anchor over nonce, and must name the
// device the factory record (binding) holds. nonce is what
// claimEndorseChallenge took out of storage: it is spent whatever the outcome.
func (s *RestService) checkEndorseEvidence(
	ctx context.Context,
	account *entities.ACMEAccount,
	nonce string,
	identifier string,
	binding *entities.ExternalAccountBinding,
	payload []byte,
) (*endorseEvidenceRecord, error) {
	required, err := s.endorseEvidenceRequired(ctx, account)
	if err != nil {
		return nil, evidenceRefused("tenant settings unavailable", err)
	}
	answer, present, parseErr := endorse01.ParseEvidence(payload)
	// ParseEvidence reports a payload that does not decode as present, so
	// malformed evidence is refused below and only the explicit empty
	// answer can be waived.
	if !present {
		if required {
			return nil, evidenceRefused("endorse-01 requires hardware evidence", nil)
		}
		return nil, nil
	}

	if parseErr != nil {
		return nil, evidenceRefused("malformed evidence", parseErr)
	}
	if nonce == "" {
		return nil, evidenceRefused("the challenge nonce is spent", nil)
	}
	rawNonce, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil {
		return nil, evidenceRefused("the challenge nonce is unreadable", err)
	}
	if subtle.ConstantTimeCompare([]byte(answer.Key), []byte(identifier)) != 1 {
		return nil, evidenceRefused("the evidence vouches for another key", nil)
	}
	if binding == nil {
		// EAB was waived (Params.EndorseEABOptional), so the handler
		// resolved no binding. Evidence is still matched against a factory
		// record: the account's own, validated as if EAB were required.
		binding, err = s.endorseEvidenceBinding(ctx, account, identifier)
		if err != nil {
			return nil, evidenceRefused("no factory record is bound to this account", err)
		}
	}
	if binding == nil || binding.DeviceInfo == nil || binding.DeviceInfo.HardwareID == "" || binding.DeviceInfo.EKPublicKeyHash == "" {
		return nil, evidenceRefused("no factory record names this device", nil)
	}
	if !ekIdentifierHashMatches(identifier, binding.DeviceInfo.EKPublicKeyHash) {
		return nil, evidenceRefused("the factory record names another key", nil)
	}
	if s.endorseEvidence == nil || s.endorseEvidence.Formats == nil {
		return nil, evidenceRefused("no evidence format is configured", nil)
	}
	entry, err := s.endorseEvidence.Formats.Lookup(format.Name(answer.Format))
	if err != nil {
		return nil, evidenceRefused("unknown evidence format "+answer.Format, err)
	}
	if !slices.Contains(entry.RootPurposes, string(truststore.PurposeHardwareRoot)) || entry.Verifier == nil {
		return nil, evidenceRefused("evidence format "+answer.Format+" is not a hardware-root format", nil)
	}
	anchors, err := truststore.HardwareRoots(s.endorseEvidence.Roots)
	if err != nil {
		return nil, evidenceRefused("no hardware root is trusted", err)
	}
	evidence, err := answer.Payload()
	if err != nil {
		return nil, evidenceRefused("malformed evidence", err)
	}
	result, err := s.endorseEvidence.Formats.Verify(ctx, format.Evidence{
		Format: entry.Name,
		Nonce:  rawNonce,
		Body:   format.HardwareRoot{Payload: evidence, Anchors: anchors},
	})
	if err != nil {
		return nil, evidenceRefused("the evidence does not verify", err)
	}
	proved, ok := result.Detail.(format.HardwareRoot)
	if !ok || proved.Device == "" {
		return nil, evidenceRefused("the evidence names no device", nil)
	}
	if subtle.ConstantTimeCompare([]byte(proved.Device), []byte(binding.DeviceInfo.HardwareID)) != 1 {
		return nil, evidenceRefused("the evidence names another device than the factory record", nil)
	}
	return &endorseEvidenceRecord{format: answer.Format, hardwareID: proved.Device, bindingID: binding.ID, required: required}, nil
}
