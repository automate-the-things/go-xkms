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
	"encoding/json"
	"errors"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// EK credential activation errors (#2875).
var (
	// ErrTCGEKActivationRequired is returned when IssueEKCertificate is
	// called without an activation token, or with one this CA never minted,
	// already spent or let expire, and when generic issuance names the
	// tcg-ek profile. The CA never signs an endorsement key on
	// its public key alone (TCG EK Credential Profile v2.6 §2.2).
	ErrTCGEKActivationRequired = errors.New("ca: EK certificate issuance requires a completed credential activation")

	// ErrTCGEKActivationMismatch is returned when the activation token was
	// minted for another endorsement key or another tenant than the
	// certificate request names.
	ErrTCGEKActivationMismatch = errors.New("ca: EK credential activation was completed for another key or tenant")

	// ErrEKActivationStoreNotAtomic is returned when the CA's store cannot
	// delete a record conditionally, so it cannot consume an activation
	// exactly once across replicas.
	ErrEKActivationStoreNotAtomic = errors.New("ca: the CA's store has no atomic delete for single-use EK activations")
)

// ekActivationPendingPrefix and ekActivationTokenPrefix are where the CA's
// shared store keeps EK credential challenges awaiting their secret and
// completed activations awaiting their certificate.
const (
	ekActivationPendingPrefix = "ek-activation/pending/"
	ekActivationTokenPrefix   = "ek-activation/token/"
)

// maxEKActivationsPerTenant bounds the live records one tenant holds under
// each prefix, beneath the CA-wide maxPendingEnrollments.
const maxEKActivationsPerTenant = 256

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

// ekActivationRecord is an EK credential challenge awaiting its secret
// (under ekActivationPendingPrefix, SecretDigest set) or a completed
// activation awaiting its certificate (under ekActivationTokenPrefix). Both
// live in the CA's shared store (#3613 finding 4), so another replica, or
// this CA after a restart, completes and redeems them.
type ekActivationRecord struct {
	TenantID     string    `json:"tenant_id"`
	EKDigest     []byte    `json:"ek_digest"`
	SecretDigest []byte    `json:"secret_digest,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// ekActivationQuota is how many live records a store prefix holds, in all
// and for one tenant.
type ekActivationQuota struct {
	total, tenant int
}

// ekActivationBackend is the shared store activation records live in: the
// CA's revocation store, which every replica shares, or, for a CA built
// without one, a store of its own.
func (ca *CA) ekActivationBackend() storage.Backend {
	if ca.revocationStore != nil {
		return ca.revocationStore
	}
	ca.ekActivationMemoryOnce.Do(func() { ca.ekActivationMemory = storage.NewMemory() })
	return ca.ekActivationMemory
}

// countEKActivations counts the live records under prefix, in all and for
// tenantID, and deletes the expired ones it meets.
func (ca *CA) countEKActivations(ctx context.Context, prefix, tenantID string, now time.Time) (ekActivationQuota, error) {
	store := ca.ekActivationBackend()
	var quota ekActivationQuota
	var expired []string
	err := store.Scan(ctx, prefix, func(key string, value []byte) error {
		var rec ekActivationRecord
		if err := json.Unmarshal(value, &rec); err != nil || !now.Before(rec.ExpiresAt) {
			expired = append(expired, key)
			return nil
		}
		quota.total++
		if rec.TenantID == tenantID {
			quota.tenant++
		}
		return nil
	})
	if err != nil {
		return quota, &errs.Wrapped{Msg: "scan EK activations", Err: err}
	}
	for _, key := range expired {
		// An expired record is refused when taken, so losing this delete
		// to another replica changes nothing.
		_ = store.Delete(ctx, key)
	}
	return quota, nil
}

// putEKActivation stores rec under prefix and a fresh random id, which it
// returns. A tenant holds at most maxEKActivationsPerTenant live records
// under a prefix and the CA maxPendingEnrollments, so one tenant cannot
// exhaust the capacity of the others (ErrTCGEnrollmentLimit).
func (ca *CA) putEKActivation(ctx context.Context, prefix string, rec *ekActivationRecord, now time.Time) (string, error) {
	quota, err := ca.countEKActivations(ctx, prefix, rec.TenantID, now)
	if err != nil {
		return "", err
	}
	if quota.tenant >= maxEKActivationsPerTenant || quota.total >= maxPendingEnrollments {
		return "", ErrTCGEnrollmentLimit
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", &errs.Wrapped{Msg: "generate EK activation id", Err: err}
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	buf, err := json.Marshal(rec)
	if err != nil {
		return "", &errs.Wrapped{Msg: "encode EK activation", Err: err}
	}
	stored, err := ca.ekActivationBackend().PutIfAbsent(ctx, prefix+id, buf)
	if err != nil {
		return "", &errs.Wrapped{Msg: "store EK activation", Err: err}
	}
	if !stored {
		return "", &errs.Wrapped{Msg: "store EK activation", Err: errors.New("id collision")}
	}
	return id, nil
}

// takeEKActivation atomically removes and returns the record under
// prefix+id. It returns nil when there is none, or when another caller (on
// any replica) removed it first: a record is consumed exactly once.
func (ca *CA) takeEKActivation(ctx context.Context, prefix, id string) (*ekActivationRecord, error) {
	if raw, err := base64.RawURLEncoding.DecodeString(id); err != nil || len(raw) != 32 {
		return nil, nil
	}
	store := ca.ekActivationBackend()
	deleter, ok := store.(storage.CompareAndDeleter)
	if !ok {
		return nil, ErrEKActivationStoreNotAtomic
	}
	key := prefix + id
	value, err := store.Get(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, &errs.Wrapped{Msg: "read EK activation", Err: err}
	}
	deleted, err := deleter.CompareAndDelete(ctx, key, value)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "consume EK activation", Err: err}
	}
	if !deleted {
		return nil, nil
	}
	rec := &ekActivationRecord{}
	if err := json.Unmarshal(value, rec); err != nil {
		return nil, &errs.Wrapped{Msg: "decode EK activation", Err: err}
	}
	return rec, nil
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
func (ca *CA) BeginEKActivation(ctx context.Context, tenantID string, ekPub crypto.PublicKey, activationKeyPublic []byte) (*EKActivationChallenge, error) {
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
	id, err := ca.putEKActivation(ctx, ekActivationPendingPrefix, &ekActivationRecord{
		TenantID:     tenantID,
		SecretDigest: secretDigest[:],
		ExpiresAt:    expiresAt,
		EKDigest:     digest[:],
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
func (ca *CA) CompleteEKActivation(ctx context.Context, challengeID string, activatedSecret []byte, tenantID string) (string, error) {
	if !ca.initialized.Load() {
		return "", ErrNotInitialized
	}
	if challengeID == "" || len(activatedSecret) == 0 {
		return "", ErrTCGActivationSecretRequired
	}
	p, err := ca.takeEKActivation(ctx, ekActivationPendingPrefix, challengeID)
	if err != nil {
		return "", err
	}
	if p == nil || p.TenantID != tenantID {
		return "", ErrTCGEnrollmentNotFound
	}
	now := time.Now()
	if !now.Before(p.ExpiresAt) {
		return "", ErrTCGEnrollmentExpired
	}
	presented := sha256.Sum256(activatedSecret)
	if subtle.ConstantTimeCompare(presented[:], p.SecretDigest) != 1 {
		return "", ErrTCGActivationSecretMismatch
	}
	return ca.putEKActivation(ctx, ekActivationTokenPrefix, &ekActivationRecord{
		TenantID:  p.TenantID,
		EKDigest:  p.EKDigest,
		ExpiresAt: now.Add(ekActivationTTL),
	}, now)
}

// spendEKActivation spends token and refuses unless it was minted for
// ekPub in tenantID and has not expired. The token is spent whether or not
// the check passes.
func (ca *CA) spendEKActivation(ctx context.Context, token string, ekPub crypto.PublicKey, tenantID string) error {
	if token == "" {
		return ErrTCGEKActivationRequired
	}
	a, err := ca.takeEKActivation(ctx, ekActivationTokenPrefix, token)
	if err != nil {
		return err
	}
	if a == nil || !time.Now().Before(a.ExpiresAt) {
		return ErrTCGEKActivationRequired
	}
	digest, err := ekPublicDigest(ekPub)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(digest[:], a.EKDigest) != 1 || a.TenantID != tenantID {
		return ErrTCGEKActivationMismatch
	}
	return nil
}
