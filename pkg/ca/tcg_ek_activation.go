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

package ca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// EK credential activation errors (#2875).
var (
	// ErrTCGEKActivationRequired is returned when IssueEKCertificate is
	// called without an activation token, or with one this CA never minted,
	// already spent or let expire. The CA never signs an endorsement key on
	// its public key alone (TCG EK Credential Profile v2.6 §2.2).
	ErrTCGEKActivationRequired = errors.New("ca: EK certificate issuance requires a completed credential activation")

	// ErrTCGEKActivationMismatch is returned when the activation token was
	// minted for another endorsement key or another tenant than the
	// certificate request names.
	ErrTCGEKActivationMismatch = errors.New("ca: EK credential activation was completed for another key or tenant")
)

// ekActivationTTL bounds how long a completed activation may wait for the
// certificate it authorizes.
const ekActivationTTL = 10 * time.Minute

// EKActivationChallenge is the TPM2_MakeCredential challenge BeginEKActivation
// returns. The device answers it with TPM2_ActivateCredential, which only the
// TPM holding the EK's private half, with the named activation key loaded,
// can do (TCG DevID v1.10 §6.1.2 steps 6-9).
type EKActivationChallenge struct {
	ChallengeID     string
	CredentialBlob  []byte
	EncryptedSecret []byte
	ExpiresAt       time.Time
}

// ekActivation is a completed activation awaiting its certificate.
type ekActivation struct {
	ekDigest  [sha256.Size]byte
	tenantID  string
	expiresAt time.Time
}

// ekActivationStore holds completed activations by token. Each is spent by
// the first IssueEKCertificate that presents it. The zero value is ready.
type ekActivationStore struct {
	mu   sync.Mutex
	done map[string]*ekActivation
}

// mint records a completed activation and returns its fresh random token.
func (s *ekActivationStore) mint(a *ekActivation, now time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", &errs.Wrapped{Msg: "generate EK activation token", Err: err}
	}
	token := base64.RawURLEncoding.EncodeToString(raw)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done == nil {
		s.done = make(map[string]*ekActivation)
	}
	for key, entry := range s.done {
		if !now.Before(entry.expiresAt) {
			delete(s.done, key)
		}
	}
	if len(s.done) >= maxPendingEnrollments {
		return "", ErrTCGEnrollmentLimit
	}
	s.done[token] = a
	return token, nil
}

// spend removes and returns the activation under token, or nil.
func (s *ekActivationStore) spend(token string) *ekActivation {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.done[token]
	delete(s.done, token)
	return a
}

// ekPublicDigest is the SHA-256 of an RSA or ECC endorsement key's
// SubjectPublicKeyInfo.
func ekPublicDigest(ekPub crypto.PublicKey) ([sha256.Size]byte, error) {
	switch ekPub.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
	default:
		return [sha256.Size]byte{}, ErrTCGInvalidPublicKey
	}
	spki, err := x509.MarshalPKIXPublicKey(ekPub)
	if err != nil {
		return [sha256.Size]byte{}, &errs.Joined{Lead: ErrTCGInvalidPublicKey, Cause: err}
	}
	return sha256.Sum256(spki), nil
}

// BeginEKActivation builds a TPM2_MakeCredential challenge against ekPub for
// the activation key whose marshalled TPMT_PUBLIC is activationKeyPublic, and
// holds the secret's digest for tenantID. Nothing is issued: the device must
// return the secret to CompleteEKActivation, and the token that returns is
// what IssueEKCertificate requires.
func (ca *CA) BeginEKActivation(_ context.Context, tenantID string, ekPub crypto.PublicKey, activationKeyPublic []byte) (*EKActivationChallenge, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	if tenantID == "" {
		return nil, ErrTenantRequired
	}
	digest, err := ekPublicDigest(ekPub)
	if err != nil {
		return nil, err
	}
	if len(activationKeyPublic) == 0 {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: "no activation key"}
	}
	akName, err := tpm2.ActivationKeyName(activationKeyPublic)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTCGMakeCredentialFailed, Detail: "activation key", Cause: err}
	}
	newChallenge := ca.newEKChallenge
	if newChallenge == nil {
		newChallenge = tpm2.NewCredentialChallenge
	}
	challenge, secret, err := newChallenge(ekPub, akName)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTCGMakeCredentialFailed, Detail: "EK activation", Cause: err}
	}
	if len(secret) == 0 {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: "empty credential secret"}
	}
	secretDigest := sha256.Sum256(secret)
	clear(secret)

	now := time.Now()
	expiresAt := now.Add(pendingEnrollmentTTL)
	id, err := ca.pendingEKActivations.put(&pendingEnrollment{
		tenantID:     tenantID,
		secretDigest: secretDigest,
		expiresAt:    expiresAt,
		ekDigest:     digest,
	}, now)
	if err != nil {
		return nil, err
	}
	return &EKActivationChallenge{
		ChallengeID:     id,
		CredentialBlob:  challenge.CredentialBlob,
		EncryptedSecret: challenge.EncryptedSecret,
		ExpiresAt:       expiresAt,
	}, nil
}

// CompleteEKActivation takes the secret the device recovered with
// TPM2_ActivateCredential. When it matches the challenge challengeID of
// tenantID it returns the single-use activation token IssueEKCertificate
// requires. A challenge completes at most once, whether or not it succeeds,
// so a secret replayed from it, or from any other challenge, is refused.
func (ca *CA) CompleteEKActivation(_ context.Context, challengeID string, activatedSecret []byte, tenantID string) (string, error) {
	if !ca.initialized.Load() {
		return "", ErrNotInitialized
	}
	if challengeID == "" || len(activatedSecret) == 0 {
		return "", ErrTCGActivationSecretRequired
	}
	p := ca.pendingEKActivations.take(challengeID)
	if p == nil || p.tenantID != tenantID {
		return "", ErrTCGEnrollmentNotFound
	}
	now := time.Now()
	if !now.Before(p.expiresAt) {
		return "", ErrTCGEnrollmentExpired
	}
	presented := sha256.Sum256(activatedSecret)
	if subtle.ConstantTimeCompare(presented[:], p.secretDigest[:]) != 1 {
		return "", ErrTCGActivationSecretMismatch
	}
	return ca.ekActivations.mint(&ekActivation{
		ekDigest:  p.ekDigest,
		tenantID:  p.tenantID,
		expiresAt: now.Add(ekActivationTTL),
	}, now)
}

// spendEKActivation spends token and refuses unless it was minted for
// ekPub in tenantID and has not expired. The token is spent whether or not
// the check passes.
func (ca *CA) spendEKActivation(token string, ekPub crypto.PublicKey, tenantID string) error {
	if token == "" {
		return ErrTCGEKActivationRequired
	}
	a := ca.ekActivations.spend(token)
	if a == nil || !time.Now().Before(a.expiresAt) {
		return ErrTCGEKActivationRequired
	}
	digest, err := ekPublicDigest(ekPub)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(digest[:], a.ekDigest[:]) != 1 || a.tenantID != tenantID {
		return ErrTCGEKActivationMismatch
	}
	return nil
}
