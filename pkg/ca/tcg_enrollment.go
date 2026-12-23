// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"encoding/base64"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// tpmHolder stores the TPM instance for enrollment operations using atomic
// pointer for lock-free thread safety.
var tpmInstance atomic.Pointer[tpm2.TrustedPlatformModule]

// SetTPM configures the TPM instance for enrollment operations requiring
// MakeCredentialWithExternalEK (server-side credential challenge).
//
// Thread-safe: Yes (atomic store)
func (ca *CA) SetTPM(tpm tpm2.TrustedPlatformModule) {
	tpmInstance.Store(&tpm)
}

// getTPM retrieves the configured TPM instance.
func (ca *CA) getTPM() tpm2.TrustedPlatformModule {
	ptr := tpmInstance.Load()
	if ptr == nil {
		return nil
	}
	return *ptr
}

// EnrollDevice is the challenge step of TCG enrollment per TCG TPM 2.0 Keys
// for Device Identity and Attestation Section 6.2.2.
//
// It:
//  1. Unmarshals the packed TCG-CSR-IDEVID and verifies its signature
//  2. Verifies the EK certificate the CSR carries against the configured
//     TPM-manufacturer trust anchors
//  3. Calls MakeCredentialWithExternalEK to bind a fresh secret to the EK
//     and the IAK name
//  4. Keeps the CSR, the request and a digest of the secret server-side as
//     a single-use pending enrollment that expires after
//     pendingEnrollmentTTL
//
// It returns the credential challenge and the enrollment id only: no
// certificate and never the secret. The device runs
// TPM2_ActivateCredential and presents the recovered secret to
// CompleteDeviceEnrollment, which issues the IAK and IDevID certificates
// (TCG DevID v1.00 r12 §6.1.2 step 9: issue only after the activation
// secret returns).
func (ca *CA) EnrollDevice(ctx context.Context, packedCSR []byte, request *CertificateRequest) (*TCGEnrollmentChallenge, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}

	tpm := ca.getTPM()
	if tpm == nil {
		return nil, ErrTPMNotConfigured
	}

	// Unmarshal the CSR from packed bytes
	tcgCSR, err := tpm2.UnmarshalIDevIDCSR(packedCSR)
	if err != nil {
		return nil, &errs.Detail{Err: ErrTCGCSRUnmarshalFailed, Detail: fmt.Sprintf("%v", err)}
	}

	csrContent := &tcgCSR.CsrContents

	// Verify EK certificate exists in the CSR
	if len(csrContent.EkCert) == 0 {
		return nil, ErrTCGMissingEKCert
	}

	// Parse EK certificate and any intermediates the request supplied
	// alongside it (PEM), or the sole leaf (DER).
	ekCert, ekIntermediates, err := parseEKCertificateChain(csrContent.EkCert)
	if err != nil {
		return nil, err
	}

	// TPM 2.0 Keys for Device Identity and Attestation v1.10r9 §6.1.2 step 5b
	// / §6.2.2 step 4b: the EK certificate is verified against a configured
	// TPM-manufacturer trust anchor before the CA does anything else with
	// it, including generating the MakeCredential challenge below --
	// TPM2_ActivateCredential proves possession of the EK, not that the EK
	// belongs to a genuine TPM.
	if err := ca.verifyEKCertificateChain(ekCert, ekIntermediates); err != nil {
		return nil, err
	}

	// The CSR's signature is checked before a challenge is made for it, so
	// a pending enrollment only ever holds a request the IDevID key signed.
	if _, _, err := verifyTCGCSRIDevIDSignature(tcgCSR); err != nil {
		return nil, err
	}

	slog.Debug("EnrollDevice: generating MakeCredential challenge",
		slog.Int("ek_cert_size", len(csrContent.EkCert)),
		slog.Int("attest_pub_size", len(csrContent.AttestPub)))

	// Use MakeCredentialWithExternalEK to create the credential challenge.
	// This handles: loading IAK public key onto TPM, computing IAK Name,
	// loading external EK public key from certificate, calling TPM2_MakeCredential.
	credentialBlob, encryptedSecret, secret, err := tpm.MakeCredentialWithExternalEK(
		ekCert,
		csrContent.AttestPub,
		nil, // Let the TPM generate a random secret
	)
	if err != nil {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: fmt.Sprintf("%v", err)}
	}
	if len(secret) == 0 {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: "empty credential secret"}
	}

	// Only a digest of the secret is kept; the secret itself is cleared.
	secretDigest := sha256.Sum256(secret)
	clear(secret)

	var tenantID string
	if request != nil {
		tenantID = request.TenantID
	}
	expiresAt := time.Now().Add(pendingEnrollmentTTL)
	enrollmentID, err := ca.pendingEnrollments.put(&pendingEnrollment{
		csr:          tcgCSR,
		request:      request,
		tenantID:     tenantID,
		secretDigest: secretDigest,
		expiresAt:    expiresAt,
	}, time.Now())
	if err != nil {
		return nil, err
	}

	slog.Debug("EnrollDevice: MakeCredential succeeded, awaiting activation",
		slog.Int("credential_blob_size", len(credentialBlob)),
		slog.Int("encrypted_secret_size", len(encryptedSecret)))

	return &TCGEnrollmentChallenge{
		EnrollmentID:    enrollmentID,
		CredentialBlob:  credentialBlob,
		EncryptedSecret: encryptedSecret,
		ExpiresAt:       expiresAt,
	}, nil
}

// CompleteDeviceEnrollment is the completion step of TCG enrollment: the
// device presents the secret TPM2_ActivateCredential recovered from the
// challenge EnrollDevice issued, and only when it matches does the CA sign
// the TCG-CSR-IDEVID and return the IAK and IDevID certificates.
//
// The pending enrollment is removed on every attempt, successful or not:
// an enrollment completes at most once, and a wrong secret ends it.
// tenantID must be the tenant that started the enrollment.
//
// Returns ErrTCGActivationSecretRequired if enrollmentID or activatedSecret
// is empty, ErrTCGEnrollmentNotFound if no pending enrollment of tenantID
// has that id (unknown, already completed or replayed),
// ErrTCGEnrollmentExpired past its deadline, and
// ErrTCGActivationSecretMismatch if the secret does not match.
//
// Thread-safe: Yes
func (ca *CA) CompleteDeviceEnrollment(ctx context.Context, enrollmentID string, activatedSecret []byte, tenantID string) (*TCGEnrollmentResult, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	if enrollmentID == "" || len(activatedSecret) == 0 {
		return nil, ErrTCGActivationSecretRequired
	}

	pending := ca.pendingEnrollments.take(enrollmentID)
	if pending == nil || pending.tenantID != tenantID {
		return nil, ErrTCGEnrollmentNotFound
	}
	if !time.Now().Before(pending.expiresAt) {
		return nil, ErrTCGEnrollmentExpired
	}

	presented := sha256.Sum256(activatedSecret)
	if subtle.ConstantTimeCompare(presented[:], pending.secretDigest[:]) != 1 {
		return nil, ErrTCGActivationSecretMismatch
	}

	iakDER, idevidDER, err := ca.SignTCGCSRIDevID(ctx, pending.csr, pending.request)
	if err != nil {
		return nil, err
	}

	return &TCGEnrollmentResult{
		IAKCertDER:    iakDER,
		IDevIDCertDER: idevidDER,
	}, nil
}

// pendingEnrollmentTTL bounds how long a device has to activate the
// credential challenge and complete its enrollment.
const pendingEnrollmentTTL = 5 * time.Minute

// maxPendingEnrollments bounds the pending enrollments the CA holds, so
// challenges that are never completed cannot grow memory without bound.
const maxPendingEnrollments = 4096

// pendingEnrollment is an enrollment awaiting its activation secret.
type pendingEnrollment struct {
	csr          *tpm2.TCG_CSR_IDEVID
	vtpmEK       *VTPMEKRequest
	request      *CertificateRequest
	tenantID     string
	secretDigest [sha256.Size]byte
	expiresAt    time.Time

	// akPublicKey is the attestation key a pending AK activation
	// (BeginAKActivation) certifies once the secret matches. Unset for a
	// device enrollment.
	akPublicKey crypto.PublicKey
	// hostSecretDigest is the digest of the secret a pending vTPM EK
	// issuance (VTPMEKIssuer.Begin) sent to the host TPM's EK. Unset for
	// every other enrollment.
	hostSecretDigest [sha256.Size]byte
	// akEK is what the AK certificate records of the EK certificate
	// BeginAKActivation verified and sealed the challenge to. It is
	// computed there, so it holds no reference to the caller's input
	// buffer: a caller reusing that buffer after Begin returns cannot
	// change the EK the issued AK certificate names (#3523).
	akEK *verifiedEK
}

// pendingEnrollmentStore holds pending enrollments by id. The zero value
// is ready to use.
type pendingEnrollmentStore struct {
	mu      sync.Mutex
	pending map[string]*pendingEnrollment
}

// put stores p under a fresh random id, first dropping expired entries.
func (s *pendingEnrollmentStore) put(p *pendingEnrollment, now time.Time) (string, error) {
	idBytes := make([]byte, 32)
	if _, err := rand.Read(idBytes); err != nil {
		return "", &errs.Wrapped{Msg: "generate enrollment id", Err: err}
	}
	id := base64.RawURLEncoding.EncodeToString(idBytes)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = make(map[string]*pendingEnrollment)
	}
	for key, entry := range s.pending {
		if !now.Before(entry.expiresAt) {
			delete(s.pending, key)
		}
	}
	if len(s.pending) >= maxPendingEnrollments {
		return "", ErrTCGEnrollmentLimit
	}
	s.pending[id] = p
	return id, nil
}

// take removes and returns the pending enrollment with id, or nil.
func (s *pendingEnrollmentStore) take(id string) *pendingEnrollment {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[id]
	delete(s.pending, id)
	return p
}

// takeForTenant removes and returns the pending enrollment id only when it
// belongs to tenantID. Another tenant's attempt gets nil and leaves the
// entry for its owner.
func (s *pendingEnrollmentStore) takeForTenant(id, tenantID string) *pendingEnrollment {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[id]
	if p == nil || p.tenantID != tenantID {
		return nil
	}
	delete(s.pending, id)
	return p
}
