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
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// AKChallengeTTL is how long a pending attestation key challenge stays
// valid. The device has this long to run TPM2_ActivateCredential and return
// the recovered secret.
const AKChallengeTTL = 5 * time.Minute

// maxPendingAKChallenges bounds the pending challenge records so a caller
// cannot grow the CA's store without limit.
const maxPendingAKChallenges = 4096

// akChallengeKeyPrefix is where pending challenge records live in the CA's
// replicated store (the store revocations use), so any replica can redeem
// a challenge another replica created.
const akChallengeKeyPrefix = "tcg-ak-challenges/"

// akChallengeIDBytes is the size of a challenge ID before hex encoding.
const akChallengeIDBytes = 16

// AKChallenge is the credential challenge for an attestation key. It carries
// only what TPM2_ActivateCredential needs on the device; the plain secret
// never leaves the CA.
type AKChallenge struct {
	// ID names the pending challenge in ActivateAKCertificate.
	ID string
	// CredentialBlob is the TPM2B_ID_OBJECT TPM2_MakeCredential defines.
	CredentialBlob []byte
	// EncryptedSecret is the TPM2B_ENCRYPTED_SECRET TPM2_MakeCredential
	// defines.
	EncryptedSecret []byte
	// ExpiresAt is when the challenge stops being accepted.
	ExpiresAt time.Time
}

// akChallengeRecord is the server-side half of an AKChallenge, stored as
// JSON in the CA's replicated store. It is a snapshot of the certificate
// inputs: nothing in it aliases the caller's request, so changing that
// request after ChallengeAKCertificate returns cannot change what
// ActivateAKCertificate signs.
type akChallengeRecord struct {
	IssuerID     string                   `json:"issuer_id"`
	TenantID     string                   `json:"tenant_id"`
	Subject      Subject                  `json:"subject"`
	SANS         *SubjectAlternativeNames `json:"sans,omitempty"`
	AKPublicArea []byte                   `json:"ak_public_area"`
	SecretDigest []byte                   `json:"secret_digest"`
	ExpiresAt    time.Time                `json:"expires_at"`
}

// certificateRequest rebuilds the certificate request the challenge was
// created for.
func (r *akChallengeRecord) certificateRequest() *CertificateRequest {
	return &CertificateRequest{
		Subject:  r.Subject,
		SANS:     r.SANS,
		TenantID: r.TenantID,
	}
}

func akChallengeKey(issuer, id string) string {
	return akChallengePrefix(issuer) + id
}

// akChallengePrefix is the namespace of one issuer's pending challenges. A
// challenge lives under the issuer that created it, so another issuer that
// shares the store (NewCA hands its root and intermediate one store) never
// finds it, while every replica of the same issuer does.
func akChallengePrefix(issuer string) string {
	return akChallengeKeyPrefix + issuer + "/"
}

// akIssuerID names the CA's issuing key: the SHA-256 of its issuing
// certificate's SubjectPublicKeyInfo, in hex. Replicas of one issuer share
// its key and so its ID; a different issuer, even one with the same subject,
// has another.
func (ca *CA) akIssuerID() (string, error) {
	ca.mu.RLock()
	cert := ca.getIssuingCertificate()
	ca.mu.RUnlock()
	if cert == nil {
		return "", ErrCertificateNotFound
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]), nil
}

// validAKChallengeID reports whether id has the form ChallengeAKCertificate
// issues, so a caller-supplied ID never names any other store key.
func validAKChallengeID(id string) bool {
	if len(id) != 2*akChallengeIDBytes {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// akChallengeStore returns the CA's replicated store and its guarded
// delete. The consume step needs the guarded delete: a read followed by a
// plain delete would let two replicas both redeem one challenge.
func (ca *CA) akChallengeStore() (storage.Backend, storage.CompareAndDeleter, error) {
	if ca.revocationStore == nil {
		return nil, nil, &errs.Detail{Err: ErrStorageError, Detail: "attestation key challenges need the CA's replicated store"}
	}
	cad, ok := ca.revocationStore.(storage.CompareAndDeleter)
	if !ok {
		return nil, nil, &errs.Detail{Err: ErrStorageError, Detail: "the CA's store has no guarded delete for attestation key challenges"}
	}
	return ca.revocationStore, cad, nil
}

// ChallengeAKCertificate is the first step of attestation key certification
// (TPM 2.0 Keys for Device Identity and Attestation §6.1.2 steps 5b-7). It
// verifies the EK certificate chain against the configured TPM-manufacturer
// trust anchors, checks the AK public area (a marshalled TPMT_PUBLIC) is a
// restricted signing key with fixedTPM and fixedParent, and binds a fresh
// secret to the AK Name and the EK.
//
// The challenge is built in software from public material
// (tpm2.ActivationKeyName and newEKCredentialChallenge), so the CA needs no
// TPM and the secret never crosses a TPM bus. It is wrapped with the name
// algorithm and AES key size of the EK's TCG template, so a high-range EK
// (a P-384 EK with SHA-384 and AES-256, say) can activate it; an EK no
// template describes is refused before a challenge exists. The pending
// record is stored in the CA's replicated store under the issuer's
// namespace, so any replica of the same issuer can redeem it.
//
// Nothing is signed here. The certificate is issued by ActivateAKCertificate
// once the device returns the secret its TPM recovered with
// TPM2_ActivateCredential, which only the TPM holding both the EK and the AK
// can do. A request carrying an external Signer or IssuerCert is refused:
// those cannot travel to the replica that redeems the challenge.
//
// ekCertChain is the EK certificate in DER, or PEM with any intermediates
// after the leaf.
//
// Thread-safe: Yes
func (ca *CA) ChallengeAKCertificate(ctx context.Context, request *CertificateRequest, akPublicArea, ekCertChain []byte) (*AKChallenge, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	if request == nil {
		return nil, ErrInvalidRequest
	}
	if request.Signer != nil || request.IssuerCert != nil {
		return nil, &errs.Detail{Err: ErrTCGInvalidIssuer, Detail: "an attestation key challenge is issued by the CA's own key"}
	}

	if _, err := parseAKPublicArea(akPublicArea); err != nil {
		return nil, err
	}

	if len(ekCertChain) == 0 {
		return nil, ErrTCGMissingEKCert
	}
	ekCert, ekIntermediates, err := parseEKCertificateChain(ekCertChain)
	if err != nil {
		return nil, err
	}
	if err := ca.verifyEKCertificateChain(ekCert, ekIntermediates); err != nil {
		return nil, err
	}
	if err := requireEKCredentialPurpose(ekCert); err != nil {
		return nil, err
	}
	// The challenge is wrapped with the EK's template parameters; an EK no
	// TCG template describes is refused here, before anything is stored.
	if _, err := ekTemplateFor(ekCert.PublicKey); err != nil {
		return nil, err
	}

	store, cad, err := ca.akChallengeStore()
	if err != nil {
		return nil, err
	}
	issuer, err := ca.akIssuerID()
	if err != nil {
		return nil, err
	}

	akName, err := tpm2.ActivationKeyName(akPublicArea)
	if err != nil {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: fmt.Sprintf("%v", err)}
	}
	credentialBlob, encryptedSecret, secret, err := newEKCredentialChallenge(ekCert.PublicKey, akName)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(secret)
	clear(secret)

	idBytes := make([]byte, akChallengeIDBytes)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: fmt.Sprintf("generate challenge id: %v", err)}
	}
	id := hex.EncodeToString(idBytes)

	record := akChallengeRecord{
		IssuerID:     issuer,
		TenantID:     request.TenantID,
		Subject:      request.Subject,
		SANS:         request.SANS,
		AKPublicArea: akPublicArea,
		SecretDigest: digest[:],
		ExpiresAt:    ca.now().Add(AKChallengeTTL).UTC(),
	}
	// Marshalling snapshots the request: the stored bytes share nothing
	// with the caller's slices.
	buf, err := json.Marshal(&record)
	if err != nil {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: fmt.Sprintf("encode challenge: %v", err)}
	}

	if err := ca.reserveAKChallengeCapacity(ctx, store, cad, issuer); err != nil {
		return nil, err
	}
	stored, err := store.PutIfAbsent(ctx, akChallengeKey(issuer, id), buf)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrStorageError, Detail: "store attestation key challenge", Cause: err}
	}
	if !stored {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: "challenge id collision"}
	}

	return &AKChallenge{
		ID:              id,
		CredentialBlob:  credentialBlob,
		EncryptedSecret: encryptedSecret,
		ExpiresAt:       record.ExpiresAt,
	}, nil
}

// reserveAKChallengeCapacity refuses a new challenge while
// maxPendingAKChallenges records are pending, after dropping the expired
// ones.
func (ca *CA) reserveAKChallengeCapacity(ctx context.Context, store storage.Backend, cad storage.CompareAndDeleter, issuer string) error {
	keys, err := store.List(ctx, akChallengePrefix(issuer))
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "list attestation key challenges", Cause: err}
	}
	if len(keys) < maxPendingAKChallenges {
		return nil
	}
	if err := ca.pruneExpiredAKChallenges(ctx, store, cad, issuer); err != nil {
		return err
	}
	keys, err = store.List(ctx, akChallengePrefix(issuer))
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "list attestation key challenges", Cause: err}
	}
	if len(keys) >= maxPendingAKChallenges {
		return ErrTCGAKChallengeLimit
	}
	return nil
}

// pruneExpiredAKChallenges deletes expired and unreadable challenge
// records. Each delete is guarded on the bytes read, so a record another
// replica consumed or replaced meanwhile is left alone.
func (ca *CA) pruneExpiredAKChallenges(ctx context.Context, store storage.Backend, cad storage.CompareAndDeleter, issuer string) error {
	now := ca.now()
	stale := make(map[string][]byte)
	err := store.Scan(ctx, akChallengePrefix(issuer), func(key string, value []byte) error {
		var record akChallengeRecord
		if json.Unmarshal(value, &record) != nil || !now.Before(record.ExpiresAt) {
			stale[key] = append([]byte(nil), value...)
		}
		return nil
	})
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "scan attestation key challenges", Cause: err}
	}
	for key, value := range stale {
		if _, err := cad.CompareAndDelete(ctx, key, value); err != nil {
			return &errs.Joined{Lead: ErrStorageError, Detail: "prune attestation key challenge", Cause: err}
		}
	}
	return nil
}

// ActivateAKCertificate is the second step of attestation key certification
// (§6.1.2 steps 8-9). It takes the challenge ID and the secret the device's
// TPM recovered with TPM2_ActivateCredential, compares it in constant time
// with the secret bound to the challenge, and only then issues the AK
// certificate under the tcg-ak profile, whose policy OIDs assert TPM
// residency.
//
// tenantID must name the tenant the challenge was issued to; another
// tenant's call is refused as an unknown challenge and leaves the record in
// place, so a foreign caller that learned the ID cannot cancel it. Only the
// issuer that created the challenge redeems it: another issuer sharing the
// store (the root of an intermediate, say) refuses it the same way. Every
// call by the owning tenant consumes the challenge, atomically across
// replicas: an expired challenge and a wrong or empty secret are refused,
// and a replay finds no challenge.
//
// Thread-safe: Yes
func (ca *CA) ActivateAKCertificate(ctx context.Context, challengeID, tenantID string, activatedSecret []byte) (*x509.Certificate, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	if !validAKChallengeID(challengeID) {
		return nil, ErrTCGAKChallengeUnknown
	}
	store, cad, err := ca.akChallengeStore()
	if err != nil {
		return nil, err
	}

	issuer, err := ca.akIssuerID()
	if err != nil {
		return nil, err
	}
	key := akChallengeKey(issuer, challengeID)
	buf, err := store.Get(ctx, key)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrTCGAKChallengeUnknown
		}
		return nil, &errs.Joined{Lead: ErrStorageError, Detail: "get attestation key challenge", Cause: err}
	}
	var record akChallengeRecord
	if err := json.Unmarshal(buf, &record); err != nil {
		return nil, &errs.Joined{Lead: ErrStorageError, Detail: "decode attestation key challenge", Cause: err}
	}
	// The record names its issuer too, so a record that reached this
	// issuer's namespace by any other route is still not this issuer's to
	// sign.
	if record.TenantID != tenantID || record.IssuerID != issuer {
		return nil, ErrTCGAKChallengeUnknown
	}

	// Consume before judging the answer: only the caller whose guarded
	// delete removed these exact bytes may go on, on any replica.
	consumed, err := cad.CompareAndDelete(ctx, key, buf)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrStorageError, Detail: "consume attestation key challenge", Cause: err}
	}
	if !consumed {
		return nil, ErrTCGAKChallengeUnknown
	}

	if !ca.now().Before(record.ExpiresAt) {
		return nil, ErrTCGAKChallengeExpired
	}
	got := sha256.Sum256(activatedSecret)
	if len(activatedSecret) == 0 || subtle.ConstantTimeCompare(got[:], record.SecretDigest) != 1 {
		return nil, ErrTCGAKActivationFailed
	}

	akPublicKey, err := parseAKPublicArea(record.AKPublicArea)
	if err != nil {
		return nil, err
	}
	return ca.issueAKCertificate(ctx, record.certificateRequest(), akPublicKey)
}

// parseAKPublicArea parses a marshalled TPMT_PUBLIC and returns its public
// key, refusing any area that is not a restricted signing key bound to its
// TPM (fixedTPM) and parent (fixedParent) -- the attributes the tcg-ak
// profile's verifiedTPMResidency and verifiedTPMRestricted OIDs assert.
func parseAKPublicArea(area []byte) (crypto.PublicKey, error) {
	if len(area) == 0 {
		return nil, &errs.Detail{Err: ErrTCGAKInvalidPublicArea, Detail: "empty public area"}
	}
	pub, err := gotpm.Unmarshal[gotpm.TPMTPublic](area)
	if err != nil {
		return nil, &errs.Detail{Err: ErrTCGAKInvalidPublicArea, Detail: fmt.Sprintf("%v", err)}
	}
	attrs := pub.ObjectAttributes
	switch {
	case !attrs.Restricted:
		return nil, &errs.Detail{Err: ErrTCGAKInvalidPublicArea, Detail: "restricted not set"}
	case !attrs.SignEncrypt || attrs.Decrypt:
		return nil, &errs.Detail{Err: ErrTCGAKInvalidPublicArea, Detail: "not a signing-only key"}
	case !attrs.FixedTPM:
		return nil, &errs.Detail{Err: ErrTCGAKInvalidPublicArea, Detail: "fixedTPM not set"}
	case !attrs.FixedParent:
		return nil, &errs.Detail{Err: ErrTCGAKInvalidPublicArea, Detail: "fixedParent not set"}
	}
	key, err := tpm2.ExtractPublicKeyFromTPMPublic(area)
	if err != nil {
		return nil, &errs.Detail{Err: ErrTCGAKInvalidPublicArea, Detail: fmt.Sprintf("%v", err)}
	}
	return key, nil
}

// refuseVerifiedOnlyProfile refuses a profile the generic issuance and
// CSR-signing paths must never apply. The tcg-ak and tcg-iak profiles stamp
// the verifiedTPMResidency and verifiedTPMRestricted policies, which are true
// only for a key ActivateAKCertificate or the TCG-CSR-IDEVID path proved
// resident in a genuine TPM, so a caller with ordinary issuance permission
// cannot select either for a key of its choosing. name is the caller's
// spelling, judged after the registry's trim and case-fold; resolved is the
// profile it names in the registry (nil when not yet resolved), judged by
// its own name so an alias registration cannot reach it either.
func refuseVerifiedOnlyProfile(name string, resolved ProfileProvider) error {
	if isVerifiedOnlyProfileName(name) {
		return &errs.Detail{Err: ErrProfileRequiresVerifiedIssuance, Detail: strings.TrimSpace(name)}
	}
	if resolved != nil && isVerifiedOnlyProfileName(resolved.Name()) {
		return &errs.Detail{Err: ErrProfileRequiresVerifiedIssuance, Detail: resolved.Name()}
	}
	return nil
}

// isVerifiedOnlyProfileName reports whether name resolves to the tcg-ak or
// tcg-iak profile, normalised the way the profile registry normalises it.
func isVerifiedOnlyProfileName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case ProfileNameTCGAttestationKey, ProfileNameTCGInitialAK:
		return true
	}
	return false
}
