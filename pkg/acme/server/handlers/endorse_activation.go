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

package handlers

import (
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// endorse-01 EK credential activation (#2875).
//
// The CA issues an EK certificate only after the device proved it holds the
// EK's private half: a TPM2_MakeCredential challenge against the EK, which
// only that TPM can answer with TPM2_ActivateCredential (TCG EK Credential
// Profile v2.7 §2.2, TCG DevID v1.10 §6.1.2). endorse-01's identifier is the
// EK itself, not an address, so the server never dials the device; the
// exchange runs over two client POSTs to the challenge URL:
//
//  1. {"activationKey": base64url(TPMT_PUBLIC)}: the server builds the
//     challenge against the EK the account's binding authorizes and answers
//     with the challenge object, still pending, carrying "ekActivation"
//     (challengeId, credentialBlob, encryptedSecret, expires).
//  2. {"challengeId": ..., "secret": base64url(secret)}: the verifier hands
//     the secret to the CA, which mints a single-use activation token bound
//     to the EK and the account's tenant. The token is recorded on the
//     challenge and spent by finalization. This answer also carries the
//     hardware evidence ("format", "evidence", "key"), which is checked
//     before the secret reaches the CA (endorse_evidence.go).
//
// Any other answer (an empty payload included) is refused: no endorse-01
// challenge becomes valid without a completed activation.

var (
	// ErrEndorseActivationRequired is returned when an endorse-01 challenge
	// is answered without the secret of a completed EK credential activation.
	ErrEndorseActivationRequired = errors.New("handlers: endorse-01 requires EK credential activation: answer the challenge with its challengeId and the activated secret")

	// ErrEndorseActivationUnsupported is returned when the server's CA does
	// not run EK credential activation.
	ErrEndorseActivationUnsupported = errors.New("handlers: the CA does not support EK credential activation")

	// ErrEndorseActivationMalformed is returned for an activation payload
	// that does not decode, that mixes the begin and complete steps, or
	// that sends evidence with the begin step.
	ErrEndorseActivationMalformed = errors.New("handlers: malformed endorse-01 activation payload")

	// ErrEndorseActivationNotBound is returned when the completion names an
	// EK credential challenge other than the one the begin step started on
	// this ACME challenge.
	ErrEndorseActivationNotBound = errors.New("handlers: the endorse-01 completion names another challenge's EK activation")
)

// endorseActivationPayload is the client's endorse-01 challenge payload: the
// begin step carries ActivationKey, the complete step ChallengeID, Secret and
// the hardware evidence.
type endorseActivationPayload struct {
	ActivationKey string `json:"activationKey,omitempty"`
	ChallengeID   string `json:"challengeId,omitempty"`
	Secret        string `json:"secret,omitempty"`
	// Evidence is only seen here, so that the begin step can refuse it;
	// checkEndorseEvidence reads it.
	Evidence json.RawMessage `json:"evidence,omitempty"`
}

// endorseActivationChallenge is the "ekActivation" member of the challenge
// object the server answers the begin step with. Byte fields are base64url
// without padding.
type endorseActivationChallenge struct {
	ChallengeID     string `json:"challengeId"`
	CredentialBlob  string `json:"credentialBlob"`
	EncryptedSecret string `json:"encryptedSecret"`
	Expires         string `json:"expires"`
}

// ekActivator is the CA capability endorse-01 needs: ca.TCGCA provides it.
type ekActivator interface {
	BeginEKActivation(ctx context.Context, tenantID string, ekPub crypto.PublicKey, activationKeyPublic []byte) (*ca.EKActivationChallenge, error)
	CompleteEKActivation(ctx context.Context, challengeID string, activatedSecret []byte, tenantID string) (string, error)
}

// parseEndorseActivation decodes an endorse-01 payload. An empty payload, or
// "{}", decodes to the zero value.
func parseEndorseActivation(payload []byte) (*endorseActivationPayload, error) {
	p := &endorseActivationPayload{}
	if len(payload) == 0 {
		return p, nil
	}
	if err := json.Unmarshal(payload, p); err != nil {
		return nil, errors.Join(ErrEndorseActivationMalformed, err)
	}
	if p.ActivationKey != "" && (p.ChallengeID != "" || p.Secret != "" || len(p.Evidence) != 0) {
		return nil, ErrEndorseActivationMalformed
	}
	return p, nil
}

// beginEndorseActivation answers the begin step of a pending endorse-01
// challenge when payload carries one, and reports whether it did (the
// response is then written). The challenge is built against the EK the
// account's binding authorizes, never against a key the payload names, and
// for the tenant the certificate would be issued under. The challenge stays
// pending.
func (s *RestService) beginEndorseActivation(
	w http.ResponseWriter,
	r *http.Request,
	authz *entities.ACMEAuthorization,
	challenge *entities.ACMEChallenge,
	payload []byte,
	authorizedIdentity, tenantID string,
	dao authorizationDAO,
) bool {
	p, err := parseEndorseActivation(payload)
	if err != nil {
		writeError(w, common.MalformedError("Malformed endorse-01 activation payload", nil))
		return true
	}
	if p.ActivationKey == "" {
		// A completion naming another challenge's activation is refused
		// here, before anything is consumed or the challenge changes state.
		if p.ChallengeID != "" && subtle.ConstantTimeCompare([]byte(p.ChallengeID), []byte(challenge.EKActivationID)) != 1 {
			writeError(w, common.MalformedError(ErrEndorseActivationNotBound.Error(), nil))
			return true
		}
		return false
	}
	// One live activation per ACME challenge: a repeated begin step must
	// not hold another CA entry while the first can still complete.
	if challenge.EKActivationID != "" {
		if expires, err := time.Parse(time.RFC3339, challenge.EKActivationExpires); err == nil && time.Now().Before(expires) {
			writeError(w, common.MalformedError("EK credential activation already started on this challenge; it can be restarted after "+challenge.EKActivationExpires, nil))
			return true
		}
	}
	activationKey, err := base64.RawURLEncoding.DecodeString(p.ActivationKey)
	if err != nil {
		writeError(w, common.MalformedError("Malformed endorse-01 activation key", nil))
		return true
	}
	ekPub, ok := decodeEndorse01PublicKey(authorizedIdentity)
	if !ok {
		writeError(w, common.BadPublicKey("The authorized endorse-01 identifier is not an endorsement key"))
		return true
	}
	activator, ok := s.ca.(ekActivator)
	if !ok || s.ca == nil {
		writeError(w, common.ServerInternal(ErrEndorseActivationUnsupported.Error()))
		return true
	}
	began, err := activator.BeginEKActivation(r.Context(), tenantID, ekPub, activationKey)
	if err != nil {
		s.logger.Warn("endorse-01 activation refused",
			slog.String("error", err.Error()),
			slog.Uint64("challengeID", challenge.ID))
		if errors.Is(err, ca.ErrTCGEnrollmentLimit) {
			writeError(w, common.RateLimited("Too many pending EK activations"))
			return true
		}
		writeError(w, common.MalformedError("EK credential activation could not be started", nil))
		return true
	}

	// Bind the CA challenge to this ACME challenge in storage, so only a
	// completion naming it validates the challenge (from any replica).
	err = updateChallenge(r.Context(), dao, authz.ID, challenge.ID, func(_ *entities.ACMEAuthorization, stored *entities.ACMEChallenge) error {
		if !stillPending(stored, challenge) {
			return errAuthorizationContended
		}
		stored.EKActivationID = began.ChallengeID
		stored.EKActivationExpires = began.ExpiresAt.UTC().Format(time.RFC3339)
		return nil
	})
	if err != nil {
		writeError(w, common.ServerInternal("Failed to record the EK credential activation"))
		return true
	}

	nonce, err := s.generateNonce()
	if err != nil {
		writeError(w, common.ServerInternal("Unable to generate nonce"))
		return true
	}
	w.Header().Set("Replay-Nonce", nonce)
	w.Header().Set("Link", "<"+s.baseRESTURI+"/acme/directory>;rel=\"index\"")
	w.Header().Set("Content-Type", "application/json")
	encodeJSONWithLogger(w, struct {
		Type         string                     `json:"type"`
		URL          string                     `json:"url"`
		Status       string                     `json:"status"`
		Token        string                     `json:"token"`
		EKActivation endorseActivationChallenge `json:"ekActivation"`
	}{
		Type:   challenge.Type,
		URL:    challenge.URL,
		Status: challenge.Status,
		Token:  challenge.Token,
		EKActivation: endorseActivationChallenge{
			ChallengeID:     began.ChallengeID,
			CredentialBlob:  base64.RawURLEncoding.EncodeToString(began.CredentialBlob),
			EncryptedSecret: base64.RawURLEncoding.EncodeToString(began.EncryptedSecret),
			Expires:         began.ExpiresAt.UTC().Format(time.RFC3339),
		},
	}, nil)
	return true
}

// completeEndorseActivation runs the complete step for the endorse-01
// verifier: it returns the activation token the CA minted for the secret in
// challenge.Payload. Nothing else completes an endorse-01 challenge.
func completeEndorseActivation(caHandle common.CertificateAuthority, challenge common.AttestationChallenge) (string, error) {
	p, err := parseEndorseActivation(challenge.Payload)
	if err != nil {
		return "", err
	}
	if p.ChallengeID == "" || p.Secret == "" {
		return "", ErrEndorseActivationRequired
	}
	if challenge.EKActivationID == "" || subtle.ConstantTimeCompare([]byte(p.ChallengeID), []byte(challenge.EKActivationID)) != 1 {
		return "", ErrEndorseActivationNotBound
	}
	secret, err := base64.RawURLEncoding.DecodeString(p.Secret)
	if err != nil {
		return "", errors.Join(ErrEndorseActivationMalformed, err)
	}
	activator, ok := caHandle.(ekActivator)
	if !ok || caHandle == nil {
		return "", ErrEndorseActivationUnsupported
	}
	token, err := activator.CompleteEKActivation(context.Background(), p.ChallengeID, secret, challenge.TenantID)
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", ErrEndorseActivationRequired
	}
	return token, nil
}

// endorseActivationLost reports whether a completion failed because its
// activation lapsed. The CA says so in two ways: the activation expired, or it
// is no longer held. Only the answer that claimed the challenge reaches the CA,
// so both are the same late answer: it decides nothing and the challenge is
// pending again.
func endorseActivationLost(err error) bool {
	return errors.Is(err, ca.ErrTCGEnrollmentNotFound) || errors.Is(err, ca.ErrTCGEnrollmentExpired)
}

// endorse01Activation returns the activation token recorded on the order's
// validated endorse-01 challenge, or "" when none is.
func endorse01Activation(validated *validatedAttestations) string {
	if validated == nil {
		return ""
	}
	for _, rec := range validated.records(common.ChallengeTypeEndorse01) {
		if rec != nil && rec.Format == common.ChallengeTypeEndorse01 && rec.EKActivation != "" {
			return rec.EKActivation
		}
	}
	return ""
}
