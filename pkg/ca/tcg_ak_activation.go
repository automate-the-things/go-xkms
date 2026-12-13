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
	"fmt"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// AKChallengeTTL is how long a pending attestation key challenge stays
// valid. The device has this long to run TPM2_ActivateCredential and return
// the recovered secret.
const AKChallengeTTL = 5 * time.Minute

// maxPendingAKChallenges bounds the server-side pending challenge table so a
// caller cannot grow it without limit.
const maxPendingAKChallenges = 4096

// AKChallenge is the credential challenge for an attestation key. It carries
// only what TPM2_ActivateCredential needs on the device; the plain secret
// never leaves the CA.
type AKChallenge struct {
	// ID names the pending challenge in ActivateAKCertificate.
	ID string
	// CredentialBlob is the TPM2B_ID_OBJECT from TPM2_MakeCredential.
	CredentialBlob []byte
	// EncryptedSecret is the TPM2B_ENCRYPTED_SECRET from TPM2_MakeCredential.
	EncryptedSecret []byte
	// ExpiresAt is when the challenge stops being accepted.
	ExpiresAt time.Time
}

// akCredentialMaker is the slice of the TPM the challenge step needs.
type akCredentialMaker interface {
	MakeCredentialWithExternalEK(ekCert *x509.Certificate, akPublicArea, secret []byte) (credentialBlob, encryptedSecret, plainSecret []byte, err error)
}

// pendingAKChallenge is the server-side half of an AKChallenge.
type pendingAKChallenge struct {
	request      *CertificateRequest
	akPublicKey  crypto.PublicKey
	secretDigest [sha256.Size]byte
	expiresAt    time.Time
}

// credentialMaker returns the injected credential maker, else the
// configured TPM, else nil.
func (ca *CA) credentialMaker() akCredentialMaker {
	if ca.akCredMaker != nil {
		return ca.akCredMaker
	}
	if tpm := ca.getTPM(); tpm != nil {
		return tpm
	}
	return nil
}

// ChallengeAKCertificate is the first step of attestation key certification
// (TPM 2.0 Keys for Device Identity and Attestation §6.1.2 steps 5b-7). It
// verifies the EK certificate chain against the configured TPM-manufacturer
// trust anchors, checks the AK public area (a marshalled TPMT_PUBLIC) is a
// restricted signing key with fixedTPM and fixedParent, and binds a fresh
// secret to the AK name and the EK with TPM2_MakeCredential.
//
// Nothing is signed here. The certificate is issued by ActivateAKCertificate
// once the device returns the secret its TPM recovered with
// TPM2_ActivateCredential, which only the TPM holding both the EK and the AK
// can do.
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

	akPublicKey, err := parseAKPublicArea(akPublicArea)
	if err != nil {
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

	maker := ca.credentialMaker()
	if maker == nil {
		return nil, ErrTPMNotConfigured
	}

	secret := make([]byte, sha256.Size)
	if _, err := rand.Read(secret); err != nil {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: fmt.Sprintf("generate secret: %v", err)}
	}
	credentialBlob, encryptedSecret, _, err := maker.MakeCredentialWithExternalEK(ekCert, akPublicArea, secret)
	if err != nil {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: fmt.Sprintf("%v", err)}
	}

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: fmt.Sprintf("generate challenge id: %v", err)}
	}
	id := hex.EncodeToString(idBytes)

	reqCopy := *request
	pending := &pendingAKChallenge{
		request:      &reqCopy,
		akPublicKey:  akPublicKey,
		secretDigest: sha256.Sum256(secret),
		expiresAt:    ca.now().Add(AKChallengeTTL),
	}
	clear(secret)

	ca.akChallengesMu.Lock()
	defer ca.akChallengesMu.Unlock()
	if ca.akChallenges == nil {
		ca.akChallenges = make(map[string]*pendingAKChallenge)
	}
	if len(ca.akChallenges) >= maxPendingAKChallenges {
		ca.pruneExpiredAKChallengesLocked()
		if len(ca.akChallenges) >= maxPendingAKChallenges {
			return nil, ErrTCGAKChallengeLimit
		}
	}
	ca.akChallenges[id] = pending

	return &AKChallenge{
		ID:              id,
		CredentialBlob:  credentialBlob,
		EncryptedSecret: encryptedSecret,
		ExpiresAt:       pending.expiresAt,
	}, nil
}

// ActivateAKCertificate is the second step of attestation key certification
// (§6.1.2 steps 8-9). It takes the challenge ID and the secret the device's
// TPM recovered with TPM2_ActivateCredential, compares it in constant time
// with the secret bound to the challenge, and only then issues the AK
// certificate under the tcg-ak profile, whose policy OIDs assert TPM
// residency.
//
// tenantID must name the tenant the challenge was issued to. Every call
// consumes the challenge: an unknown, expired, replayed or foreign-tenant ID
// and a wrong secret are refused, and the pending record is deleted.
//
// Thread-safe: Yes
func (ca *CA) ActivateAKCertificate(ctx context.Context, challengeID, tenantID string, activatedSecret []byte) (*x509.Certificate, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}

	ca.akChallengesMu.Lock()
	pending, ok := ca.akChallenges[challengeID]
	delete(ca.akChallenges, challengeID)
	ca.akChallengesMu.Unlock()

	if !ok || pending.request.TenantID != tenantID {
		return nil, ErrTCGAKChallengeUnknown
	}
	if !ca.now().Before(pending.expiresAt) {
		return nil, ErrTCGAKChallengeExpired
	}
	got := sha256.Sum256(activatedSecret)
	if len(activatedSecret) == 0 || subtle.ConstantTimeCompare(got[:], pending.secretDigest[:]) != 1 {
		return nil, ErrTCGAKActivationFailed
	}

	return ca.issueAKCertificate(ctx, pending.request, pending.akPublicKey)
}

// pruneExpiredAKChallengesLocked drops expired pending challenges. The
// caller holds akChallengesMu.
func (ca *CA) pruneExpiredAKChallengesLocked() {
	now := ca.now()
	for id, pending := range ca.akChallenges {
		if !now.Before(pending.expiresAt) {
			delete(ca.akChallenges, id)
		}
	}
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
// CSR-signing paths must never apply. The tcg-ak profile stamps the
// verifiedTPMResidency and verifiedTPMRestricted policies, which are true
// only for a key ActivateAKCertificate proved resident in a genuine TPM, so a
// caller with ordinary issuance permission cannot select it for a key of
// its choosing.
func refuseVerifiedOnlyProfile(name string) error {
	if name == ProfileNameTCGAttestationKey {
		return &errs.Detail{Err: ErrProfileRequiresVerifiedIssuance, Detail: name}
	}
	return nil
}
