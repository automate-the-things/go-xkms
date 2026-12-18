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
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"fmt"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// TCGAKActivationChallenge is the credential challenge BeginAKActivation
// returns: the TPM2_MakeCredential output bound to the requester's verified
// EK and the AK's Name. The device runs TPM2_ActivateCredential with both
// keys loaded and presents the recovered secret to CompleteAKActivation.
// It never carries the secret.
type TCGAKActivationChallenge struct {
	// ActivationID names the pending activation CompleteAKActivation ends.
	ActivationID string

	// CredentialBlob is the TPM2B_ID_OBJECT.
	CredentialBlob []byte

	// EncryptedSecret is the TPM2B_ENCRYPTED_SECRET.
	EncryptedSecret []byte

	// ExpiresAt is the deadline for CompleteAKActivation.
	ExpiresAt time.Time
}

// newAKCredentialChallenge builds the AK activation challenge. It is
// tpm2.NewCredentialChallenge, built in software so the CA needs no TPM of
// its own; tests replace it to learn the secret a real TPM would recover.
var newAKCredentialChallenge = tpm2.NewCredentialChallenge

// BeginAKActivation is the challenge step of AK certificate issuance. An AK
// certificate carries the tcg-cap-verifiedTPMResidency and
// tcg-cap-verifiedTPMRestricted policy OIDs, which TCG TPM 2.0 Keys for
// Device Identity and Attestation v1.00 r12 §4 lets a CA sign only after it
// has verified TPM residency of the key. This method:
//
//  1. Verifies the EK certificate chain (ekCertChain: one DER certificate,
//     or PEM with any intermediates after the leaf) against the configured
//     TPM-manufacturer trust anchors; with none configured it refuses.
//  2. Requires akPublicArea (a marshaled TPMT_PUBLIC) to be a restricted
//     signing key with fixedTPM and fixedParent, and not a decryption key.
//  3. Builds a TPM2_MakeCredential challenge against the EK for the AK's
//     Name and keeps a digest of its secret as a single-use pending
//     activation that expires after pendingEnrollmentTTL.
//
// It issues and stores no certificate. CompleteAKActivation issues the AK
// certificate only when the device returns the secret, which only a TPM
// holding the EK private key with the named AK loaded can recover.
//
// Thread-safe: Yes
func (ca *CA) BeginAKActivation(ctx context.Context, request *CertificateRequest, akPublicArea, ekCertChain []byte) (*TCGAKActivationChallenge, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	if request == nil {
		return nil, ErrInvalidRequest
	}
	if len(akPublicArea) == 0 {
		return nil, &errs.Detail{Err: ErrTCGAKResidencyRequired, Detail: "no ak public area"}
	}
	if len(ekCertChain) == 0 {
		return nil, &errs.Detail{Err: ErrTCGAKResidencyRequired, Detail: "no ek certificate"}
	}

	ekCert, ekIntermediates, err := parseEKCertificateChain(ekCertChain)
	if err != nil {
		return nil, err
	}
	if err := ca.verifyEKCertificateChain(ekCert, ekIntermediates); err != nil {
		return nil, err
	}

	akPub, err := restrictedSigningAKPublicKey(akPublicArea)
	if err != nil {
		return nil, err
	}

	akName, err := tpm2.ActivationKeyName(akPublicArea)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTCGInvalidPublicKey, Cause: err}
	}

	challenge, secret, err := newAKCredentialChallenge(ekCert.PublicKey, akName)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTCGMakeCredentialFailed, Cause: err}
	}
	if len(secret) == 0 {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: "empty credential secret"}
	}
	secretDigest := sha256.Sum256(secret)
	clear(secret)

	now := time.Now()
	expiresAt := now.Add(pendingEnrollmentTTL)
	activationID, err := ca.pendingAKActivations.put(&pendingEnrollment{
		request:      request,
		tenantID:     request.TenantID,
		secretDigest: secretDigest,
		expiresAt:    expiresAt,
		akPublicKey:  akPub,
		// The verified EK the challenge is sealed to: the AK certificate
		// names its digest, so an appraiser ties the AK to this EK.
		akEKCertificate: ekCert,
	}, now)
	if err != nil {
		return nil, err
	}

	return &TCGAKActivationChallenge{
		ActivationID:    activationID,
		CredentialBlob:  challenge.CredentialBlob,
		EncryptedSecret: challenge.EncryptedSecret,
		ExpiresAt:       expiresAt,
	}, nil
}

// CompleteAKActivation is the completion step of AK certificate issuance:
// the device presents the secret TPM2_ActivateCredential recovered from the
// challenge BeginAKActivation issued, and only when it matches does the CA
// sign and store the AK certificate with both TCG residency OIDs.
//
// The pending activation is removed on every attempt, successful or not:
// an activation completes at most once, and a wrong secret ends it.
// tenantID must be the tenant that began the activation.
//
// Returns ErrTCGActivationSecretRequired if activationID or activatedSecret
// is empty, ErrTCGEnrollmentNotFound if no pending activation of tenantID
// has that id (unknown, already completed or replayed),
// ErrTCGEnrollmentExpired past its deadline, and
// ErrTCGActivationSecretMismatch if the secret does not match.
//
// Thread-safe: Yes
func (ca *CA) CompleteAKActivation(ctx context.Context, activationID string, activatedSecret []byte, tenantID string) (*x509.Certificate, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	if activationID == "" || len(activatedSecret) == 0 {
		return nil, ErrTCGActivationSecretRequired
	}

	pending := ca.pendingAKActivations.take(activationID)
	if pending == nil || pending.tenantID != tenantID || pending.akPublicKey == nil {
		return nil, ErrTCGEnrollmentNotFound
	}
	if !time.Now().Before(pending.expiresAt) {
		return nil, ErrTCGEnrollmentExpired
	}

	presented := sha256.Sum256(activatedSecret)
	if subtle.ConstantTimeCompare(presented[:], pending.secretDigest[:]) != 1 {
		return nil, ErrTCGActivationSecretMismatch
	}

	return ca.issueAKCertificateNamingEK(ctx, pending.request, pending.akPublicKey, pending.akEKCertificate)
}

// restrictedSigningAKPublicKey parses a marshaled TPMT_PUBLIC and returns its
// public key only when the object is a restricted signing key with fixedTPM
// and fixedParent and is not a decryption key: the attributes the
// tcg-cap-verifiedTPMRestricted and tcg-cap-verifiedTPMResidency OIDs
// assert. Anything else is refused with ErrTCGAKNotRestrictedSigning, or
// ErrTCGInvalidPublicKey when the area does not parse.
func restrictedSigningAKPublicKey(publicArea []byte) (crypto.PublicKey, error) {
	pub, err := gotpm.Unmarshal[gotpm.TPMTPublic](publicArea)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTCGInvalidPublicKey, Cause: err}
	}
	attrs := pub.ObjectAttributes
	if !attrs.Restricted || !attrs.SignEncrypt || attrs.Decrypt || !attrs.FixedTPM || !attrs.FixedParent {
		return nil, &errs.Detail{Err: ErrTCGAKNotRestrictedSigning, Detail: fmt.Sprintf(
			"restricted=%t sign=%t decrypt=%t fixedTPM=%t fixedParent=%t",
			attrs.Restricted, attrs.SignEncrypt, attrs.Decrypt, attrs.FixedTPM, attrs.FixedParent)}
	}
	key, err := tpm2.ExtractPublicKeyFromTPMPublic(publicArea)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTCGInvalidPublicKey, Cause: err}
	}
	return key, nil
}
