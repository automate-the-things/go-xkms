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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// vTPM EK issuance errors.
var (
	// ErrVTPMEKInvalidRequest is returned when a vTPM EK request lacks the
	// VM id, the host or vTPM EK, the activation key or a TPM attribute, or
	// carries a VM id that cannot be written into the subject.
	ErrVTPMEKInvalidRequest = errors.New("ca: invalid vTPM EK certificate request")

	// ErrVTPMEKNotConfigured is returned when the vTPM EK issuer has no
	// endorsement intermediate or no host result source.
	ErrVTPMEKNotConfigured = errors.New("ca: vTPM EK issuer is not configured")

	// ErrVTPMHostResultMissing is returned when no attestation result is
	// held for the requesting host in the requesting tenant.
	ErrVTPMHostResultMissing = errors.New("ca: no attestation result for the vTPM host")

	// ErrVTPMHostResultUnavailable is returned when the host result source
	// fails: issuance is refused, never let through.
	ErrVTPMHostResultUnavailable = errors.New("ca: vTPM host attestation result unavailable")

	// ErrVTPMHostResultStale is returned when the host's result has expired,
	// is not yet valid, or was appraised longer ago than the issuer's
	// maximum age.
	ErrVTPMHostResultStale = errors.New("ca: vTPM host attestation result is stale")

	// ErrVTPMHostResultNotAffirming is returned when the host's result is
	// not an affirming boot-layer result.
	ErrVTPMHostResultNotAffirming = errors.New("ca: vTPM host attestation result is not affirming")

	// ErrVTPMEKVirtualPolicyMissing is returned when a vTPM EK certificate
	// would lack the virtual TPM policy (evidence.OIDVirtualTPMPolicy): such
	// a certificate could pass for a platform TPM's, so it is never signed
	// or returned.
	ErrVTPMEKVirtualPolicyMissing = errors.New("ca: vTPM EK certificate lacks the virtual TPM policy")
)

// DefaultVTPMHostResultMaxAge is how long after its appraisal a host result
// counts as fresh for vTPM EK issuance.
const DefaultVTPMHostResultMaxAge = 5 * time.Minute

// VTPMHostResultSource yields the latest attestation result the Verifier
// holds for a host, the host named by the SHA-256 digest of its EK's
// SubjectPublicKeyInfo. It returns nil and no error when it holds none.
type VTPMHostResultSource interface {
	HostResult(ctx context.Context, tenantID string, hostEKDigest [sha256.Size]byte) (*results.Result, error)
}

// VTPMEKIssuerConfig configures a VTPMEKIssuer.
type VTPMEKIssuerConfig struct {
	// Signer and Certificate are the endorsement intermediate that signs
	// vTPM EK certificates. Both nil means this CA's own endorsement
	// intermediate. When set, both must be given and Certificate must carry
	// the tcg-kp-EKCertificate extended key usage and certify Signer's key:
	// an ordinary CA never signs an EK certificate.
	Signer      crypto.Signer
	Certificate *x509.Certificate

	// HostResults is where the host's attestation result is read.
	HostResults VTPMHostResultSource

	// MaxResultAge bounds how long after its appraisal a host result is
	// fresh. Zero means DefaultVTPMHostResultMaxAge.
	MaxResultAge time.Duration

	// Now is the issuer's clock. Nil means time.Now.
	Now func() time.Time
}

// VTPMEKRequest asks for a vTPM EK certificate.
type VTPMEKRequest struct {
	// TenantID is the tenant the VM and its host belong to.
	TenantID string

	// VMID names the VM within its host.
	VMID string

	// HostEKPublic is the host TPM's endorsement key. Its SubjectPublicKeyInfo
	// digest names the host in the subject and in the host result lookup.
	HostEKPublic crypto.PublicKey

	// HostActivationKeyPublic is the marshalled TPMT_PUBLIC of the host TPM
	// object that answers the host's residency challenge. That challenge
	// proves the request comes from the host TPM holding HostEKPublic, not
	// from anyone who knows that public key.
	HostActivationKeyPublic []byte

	// EKPublic is the vTPM's endorsement key, the key certified.
	EKPublic crypto.PublicKey

	// ActivationKeyPublic is the marshalled TPMT_PUBLIC of the vTPM object
	// that answers the residency challenge.
	ActivationKeyPublic []byte

	// TPMManufacturer, TPMModel and TPMVersion are the vTPM's
	// tcg-at-tpmManufacturer ("id:" and eight hex digits), tcg-at-tpmModel
	// and tcg-at-tpmVersion ("id:" and eight hex digits).
	TPMManufacturer string
	TPMModel        string
	TPMVersion      string

	// TPMSpecLevel and TPMSpecRevision are the TPM library specification the
	// vTPM implements (TPM_PT_LEVEL, TPM_PT_REVISION).
	TPMSpecLevel    int
	TPMSpecRevision int
}

// VTPMEKChallenge is the pair of residency challenges answered with
// TPM2_ActivateCredential before a vTPM EK certificate is issued: one to
// the vTPM EK, one to the host EK.
type VTPMEKChallenge struct {
	ChallengeID string

	// CredentialBlob and EncryptedSecret are the vTPM's challenge, made
	// against EKPublic and the vTPM activation key.
	CredentialBlob  []byte
	EncryptedSecret []byte

	// HostCredentialBlob and HostEncryptedSecret are the host's challenge,
	// made against HostEKPublic and the host activation key.
	HostCredentialBlob  []byte
	HostEncryptedSecret []byte

	ExpiresAt time.Time
}

// VTPMEKIssuer issues vTPM EK certificates from the endorsement
// intermediate. It issues only for a host with a fresh, affirming
// attestation result, and only after the vTPM and the host TPM each prove
// with TPM2_ActivateCredential that they hold their EKs.
type VTPMEKIssuer struct {
	ca      *CA
	cfg     VTPMEKIssuerConfig
	pending pendingEnrollmentStore
}

// NewVTPMEKIssuer returns an issuer of vTPM EK certificates over ca.
func (ca *CA) NewVTPMEKIssuer(cfg VTPMEKIssuerConfig) (*VTPMEKIssuer, error) {
	if cfg.HostResults == nil {
		return nil, &errs.Detail{Err: ErrVTPMEKNotConfigured, Detail: "no host result source"}
	}
	switch {
	case cfg.Signer == nil && cfg.Certificate == nil:
		if ca.config == nil || ca.config.EndorsementIdentity() == nil {
			return nil, &errs.Joined{Lead: ErrVTPMEKNotConfigured, Detail: "endorsement intermediate", Cause: ErrEndorsementIssuerNotConfigured}
		}
	case cfg.Signer == nil || cfg.Certificate == nil:
		return nil, &errs.Detail{Err: ErrVTPMEKNotConfigured, Detail: "signer and certificate are given together"}
	default:
		if err := checkExternalEndorsementIssuer(cfg.Signer, cfg.Certificate); err != nil {
			return nil, &errs.Joined{Lead: ErrVTPMEKNotConfigured, Detail: "endorsement intermediate", Cause: err}
		}
	}
	if cfg.MaxResultAge <= 0 {
		cfg.MaxResultAge = DefaultVTPMHostResultMaxAge
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &VTPMEKIssuer{ca: ca, cfg: cfg}, nil
}

// Begin checks the host's attestation result and returns the residency
// challenge for the vTPM EK. Nothing is issued until Complete receives the
// secret the challenge protects.
func (v *VTPMEKIssuer) Begin(ctx context.Context, req *VTPMEKRequest) (*VTPMEKChallenge, error) {
	if !v.ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	hostDigest, err := validateVTPMEKRequest(req)
	if err != nil {
		return nil, err
	}
	// From here on only the issuer's own copy is used: the caller may
	// change its keys or bytes after Begin returns.
	req, err = snapshotVTPMEKRequest(req)
	if err != nil {
		return nil, err
	}
	now, err := v.checkHostResult(ctx, req.TenantID, hostDigest)
	if err != nil {
		return nil, err
	}

	akName, err := tpm2.ActivationKeyName(req.ActivationKeyPublic)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrVTPMEKInvalidRequest, Detail: "activation key", Cause: err}
	}
	challenge, secret, err := tpm2.NewCredentialChallenge(req.EKPublic, akName)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTCGMakeCredentialFailed, Detail: "vTPM EK " + req.VMID, Cause: err}
	}
	if len(secret) == 0 {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: "empty credential secret"}
	}
	secretDigest := sha256.Sum256(secret)
	clear(secret)

	// The host proves it holds the host EK: the host result is looked up
	// by that key, so without this anyone who knows a healthy host's EK
	// public key could borrow its result.
	hostAKName, err := tpm2.ActivationKeyName(req.HostActivationKeyPublic)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrVTPMEKInvalidRequest, Detail: "host activation key", Cause: err}
	}
	hostChallenge, hostSecret, err := tpm2.NewCredentialChallenge(req.HostEKPublic, hostAKName)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTCGMakeCredentialFailed, Detail: "vTPM host EK " + req.VMID, Cause: err}
	}
	if len(hostSecret) == 0 {
		return nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: "empty host credential secret"}
	}
	hostSecretDigest := sha256.Sum256(hostSecret)
	clear(hostSecret)

	expiresAt := now.Add(pendingEnrollmentTTL)
	id, err := v.pending.put(&pendingEnrollment{
		vtpmEK:           req,
		tenantID:         req.TenantID,
		secretDigest:     secretDigest,
		hostSecretDigest: hostSecretDigest,
		expiresAt:        expiresAt,
	}, now)
	if err != nil {
		return nil, err
	}
	return &VTPMEKChallenge{
		ChallengeID:         id,
		CredentialBlob:      challenge.CredentialBlob,
		EncryptedSecret:     challenge.EncryptedSecret,
		HostCredentialBlob:  hostChallenge.CredentialBlob,
		HostEncryptedSecret: hostChallenge.EncryptedSecret,
		ExpiresAt:           expiresAt,
	}, nil
}

// Complete takes the secrets the vTPM and the host TPM recovered with
// TPM2_ActivateCredential and, when both match and the host's result is
// still fresh and affirming, issues the vTPM EK certificate. A challenge
// completes at most once, whether or not it succeeds.
func (v *VTPMEKIssuer) Complete(ctx context.Context, challengeID string, activatedSecret, hostActivatedSecret []byte, tenantID string) (*x509.Certificate, error) {
	if !v.ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	if challengeID == "" || len(activatedSecret) == 0 || len(hostActivatedSecret) == 0 {
		return nil, ErrTCGActivationSecretRequired
	}
	// Only the owning tenant spends the challenge: another tenant's
	// attempt must not consume it.
	p := v.pending.takeForTenant(challengeID, tenantID)
	if p == nil || p.vtpmEK == nil {
		return nil, ErrTCGEnrollmentNotFound
	}
	now := v.cfg.Now()
	if !now.Before(p.expiresAt) {
		return nil, ErrTCGEnrollmentExpired
	}
	presented := sha256.Sum256(activatedSecret)
	hostPresented := sha256.Sum256(hostActivatedSecret)
	vtpmOK := subtle.ConstantTimeCompare(presented[:], p.secretDigest[:])
	hostOK := subtle.ConstantTimeCompare(hostPresented[:], p.hostSecretDigest[:])
	if vtpmOK&hostOK != 1 {
		return nil, ErrTCGActivationSecretMismatch
	}

	// The host result is judged again at issuance: a host whose result went
	// stale or was withdrawn while the challenge was out gets nothing.
	hostDigest, err := evidence.HostEKDigest(p.vtpmEK.HostEKPublic)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrVTPMEKInvalidRequest, Detail: "host EK", Cause: err}
	}
	// The lookup may be slow: the challenge expiry and the result's
	// freshness are judged on the clock read after it returns.
	now, err = v.checkHostResult(ctx, tenantID, hostDigest)
	if err != nil {
		return nil, err
	}
	if !now.Before(p.expiresAt) {
		return nil, ErrTCGEnrollmentExpired
	}
	return v.issue(ctx, p.vtpmEK, hostDigest, now)
}

// checkHostResult refuses unless the host holds an affirming boot-layer
// result of tenantID that is valid now and was appraised within the
// issuer's maximum age. "Now" is read after the lookup returns, so a slow
// lookup cannot stretch the result's freshness; it is returned for the
// caller's own checks.
func (v *VTPMEKIssuer) checkHostResult(ctx context.Context, tenantID string, hostDigest [sha256.Size]byte) (time.Time, error) {
	host := hex.EncodeToString(hostDigest[:])
	r, err := v.cfg.HostResults.HostResult(ctx, tenantID, hostDigest)
	now := v.cfg.Now()
	if err != nil {
		return now, &errs.Joined{Lead: ErrVTPMHostResultUnavailable, Detail: "host " + host, Cause: err}
	}
	if r == nil || r.Tenant != tenantID {
		return now, &errs.Detail{Err: ErrVTPMHostResultMissing, Detail: "host " + host}
	}
	t := now.Unix()
	if r.AppraisedAt.IsZero() || t >= r.ExpiresAt || t < r.IssuedAt ||
		now.Before(r.AppraisedAt) || now.Sub(r.AppraisedAt) > v.cfg.MaxResultAge {
		return now, &errs.Detail{Err: ErrVTPMHostResultStale, Detail: fmt.Sprintf("host %s appraised at %s", host, r.AppraisedAt.UTC().Format(time.RFC3339))}
	}
	if r.Layer != results.LayerBoot || r.Status != results.TierAffirming || r.TrustVector.Status() != results.TierAffirming {
		return now, &errs.Detail{Err: ErrVTPMHostResultNotAffirming, Detail: fmt.Sprintf("host %s layer %q status %q", host, r.Layer, r.Status)}
	}
	// The boot result's own verdict leaves out stages of the firmware
	// layer, whose result can fail beside it; every check of the boot
	// evidence the whole appraisal rests on must pass.
	for _, c := range r.Basis.Checks {
		if c.Outcome != appraisal.AppraisalPass {
			return now, &errs.Detail{Err: ErrVTPMHostResultNotAffirming, Detail: fmt.Sprintf("host %s check %s is %s", host, c.Name, c.Outcome)}
		}
	}
	return now, nil
}

// issue signs the vTPM EK certificate per TCG EK Credential Profile §3.2.
func (v *VTPMEKIssuer) issue(ctx context.Context, req *VTPMEKRequest, hostDigest [sha256.Size]byte, now time.Time) (*x509.Certificate, error) {
	iss, err := v.resolveSigner(ctx)
	if err != nil {
		return nil, err
	}
	spec, err := v.spec(ctx, req, hostDigest, now, iss)
	if err != nil {
		return nil, err
	}
	return v.sign(ctx, spec, iss)
}

// vtpmEKSigner is the endorsement intermediate that signs one vTPM EK
// certificate.
type vtpmEKSigner struct {
	signer crypto.Signer
	cert   *x509.Certificate

	// own is true when the signer is this CA's own endorsement
	// intermediate: the CA then signs under that identity and records the
	// certificate's tenant itself.
	own bool
}

// resolveSigner returns the configured endorsement intermediate, or this
// CA's own when none is configured.
func (v *VTPMEKIssuer) resolveSigner(ctx context.Context) (*vtpmEKSigner, error) {
	if v.cfg.Signer != nil {
		own := false
		if ownCert, err := v.ca.EndorsementIssuerCertificate(); err == nil && ownCert.Equal(v.cfg.Certificate) {
			own = true
		}
		return &vtpmEKSigner{signer: v.cfg.Signer, cert: v.cfg.Certificate, own: own}, nil
	}
	signer, cert, _, err := v.ca.resolveEndorsementSigner(ctx)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrVTPMEKNotConfigured, Detail: "endorsement intermediate", Cause: err}
	}
	return &vtpmEKSigner{signer: signer, cert: cert, own: true}, nil
}

// spec describes the vTPM EK certificate per TCG EK Credential Profile §3.2.
func (v *VTPMEKIssuer) spec(ctx context.Context, req *VTPMEKRequest, hostDigest [sha256.Size]byte, now time.Time, iss *vtpmEKSigner) (*CertificateSpec, error) {
	// §3.2 Key Usage: keyEncipherment for an RSA EK, keyAgreement for an
	// ECC EK. Extended Key Usage: tcg-kp-EKCertificate alone.
	keyUsage := x509.KeyUsageKeyEncipherment
	if _, ok := req.EKPublic.(*ecdsa.PublicKey); ok {
		keyUsage = x509.KeyUsageKeyAgreement
	}
	profile := &baseProfile{
		name:                  ProfileNameTCGEndorsementKey,
		keyUsage:              keyUsage,
		basicConstraintsValid: true,
		policies:              []x509.OID{evidence.OIDVirtualTPMPolicy},
		unknownExtKeyUsage:    tcgEKCertificateExtKeyUsage(),
		defaultValidity:       tcgValidityDays,
	}

	sda, err := vtpmSubjectDirectoryAttributes(req.TPMSpecLevel, req.TPMSpecRevision)
	if err != nil {
		return nil, err
	}

	// No serial is reserved for a certificate this CA could not log (#2661).
	if err := v.ca.checkIssuanceLog(); err != nil {
		return nil, err
	}
	serial, err := v.ca.serialGen.Generate(ctx)
	if err != nil {
		return nil, &errs.Detail{Err: ErrSerialGenerationFailed, Detail: fmt.Sprintf("%v", err)}
	}

	subject := pkix.Name{CommonName: evidence.VirtualTPMSubject(req.VMID, hostDigest)}
	subject, _, err = StampTenant(req.TenantID, subject, nil)
	if err != nil {
		return nil, err
	}

	// The CA's own endorsement intermediate is left implicit, so
	// issueTCGCertificate signs under its identity and records the tenant;
	// an external one is named on the request and its tenant recorded by
	// sign.
	request := &CertificateRequest{TenantID: req.TenantID}
	if !iss.own {
		request.Signer = iss.signer
		request.IssuerCert = iss.cert
	}
	return &CertificateSpec{
		Serial:             serial,
		Subject:            subject,
		NotBefore:          now.Add(-1 * time.Minute),
		NotAfter:           tcgNotAfter,
		PublicKey:          req.EKPublic,
		SignatureAlgorithm: determineSignatureAlgorithm(iss.signer.Public()),
		Profile:            profile,
		Request:            request,
		ExtraExtensions:    []pkix.Extension{sda},
		virtualTPM:         true,
		// The TCG attributes are UTF8String; a plain Go string would be
		// encoded PrintableString.
		DirectoryNames: []pkix.Name{{ExtraNames: []pkix.AttributeTypeAndValue{
			utf8NameAttribute(OIDTCGAttributeTPMManufacturer, req.TPMManufacturer),
			utf8NameAttribute(OIDTCGAttributeTPMModel, req.TPMModel),
			utf8NameAttribute(OIDTCGAttributeTPMVersion, req.TPMVersion),
		}}},
	}, nil
}

// sign signs spec with the endorsement intermediate and stores the result.
// It refuses, before the signer is used, a template without the virtual TPM
// policy, and checks the signed certificate for it again before storing or
// returning it.
func (v *VTPMEKIssuer) sign(ctx context.Context, spec *CertificateSpec, iss *vtpmEKSigner) (*x509.Certificate, error) {
	template, err := (&Issuer{Signer: iss.signer, Certificate: iss.cert}).Template(spec)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(template.Policies, evidence.OIDVirtualTPMPolicy.Equal) {
		return nil, &errs.Detail{Err: ErrVTPMEKVirtualPolicyMissing, Detail: "template " + template.Subject.CommonName}
	}
	cert, err := v.ca.issueTCGCertificate(ctx, iss.signer, iss.cert, spec)
	if err != nil {
		return nil, err
	}
	if !evidence.HasVirtualTPMPolicy(cert) {
		return nil, &errs.Detail{Err: ErrVTPMEKVirtualPolicyMissing, Detail: "certificate " + cert.Subject.CommonName}
	}
	if !iss.own && spec.Request != nil {
		// issueTCGCertificate records the tenant only for the CA's own
		// signer; the tenant must be able to revoke this one too.
		if err := v.ca.recordCertTenant(ctx, cert.SerialNumber, spec.Request.TenantID); err != nil {
			return nil, err
		}
	}
	// AK activation accepts only a certificate with this record: it shows that
	// the host was verified, which the policy and the tenant do not.
	if spec.Request != nil {
		if err := v.ca.recordVirtualEK(ctx, cert, spec.Request.TenantID); err != nil {
			return nil, err
		}
	}
	if err := v.ca.storeCertificateLocked(ctx, cert); err != nil {
		return nil, &errs.Detail{Err: ErrStorageError, Detail: fmt.Sprintf("store vTPM EK certificate %s: %v", cert.Subject.CommonName, err)}
	}
	return cert, nil
}

// validateVTPMEKRequest refuses an incomplete request and returns the host
// EK digest.
func validateVTPMEKRequest(req *VTPMEKRequest) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if req == nil {
		return zero, ErrVTPMEKInvalidRequest
	}
	if req.VMID == "" || len(req.VMID) > 64 || strings.ContainsAny(req.VMID, "@:") ||
		strings.IndexFunc(req.VMID, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) >= 0 {
		return zero, &errs.Detail{Err: ErrVTPMEKInvalidRequest, Detail: fmt.Sprintf("VM id %q", req.VMID)}
	}
	switch req.EKPublic.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
	default:
		return zero, &errs.Detail{Err: ErrVTPMEKInvalidRequest, Detail: "vTPM EK must be an RSA or ECC key"}
	}
	if len(req.ActivationKeyPublic) == 0 {
		return zero, &errs.Detail{Err: ErrVTPMEKInvalidRequest, Detail: "activation key"}
	}
	if len(req.HostActivationKeyPublic) == 0 {
		return zero, &errs.Detail{Err: ErrVTPMEKInvalidRequest, Detail: "host activation key"}
	}
	if err := ValidateTCGTPMManufacturer(req.TPMManufacturer); err != nil {
		return zero, &errs.Joined{Lead: ErrVTPMEKInvalidRequest, Detail: "TPM manufacturer", Cause: err}
	}
	if strings.TrimSpace(req.TPMModel) == "" {
		return zero, &errs.Detail{Err: ErrVTPMEKInvalidRequest, Detail: "TPM model"}
	}
	if !isTCGIDCode(req.TPMVersion) {
		return zero, &errs.Detail{Err: ErrVTPMEKInvalidRequest, Detail: fmt.Sprintf("TPM version %q", req.TPMVersion)}
	}
	if req.TPMSpecRevision <= 0 || req.TPMSpecLevel < 0 {
		return zero, &errs.Detail{Err: ErrVTPMEKInvalidRequest, Detail: "TPM specification"}
	}
	switch req.HostEKPublic.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
	default:
		return zero, &errs.Detail{Err: ErrVTPMEKInvalidRequest, Detail: "host EK must be an RSA or ECC key"}
	}
	digest, err := evidence.HostEKDigest(req.HostEKPublic)
	if err != nil {
		return zero, &errs.Joined{Lead: ErrVTPMEKInvalidRequest, Detail: "host EK", Cause: err}
	}
	// A vTPM EK that is the host EK would let the host's own residency
	// answer stand for the vTPM's.
	if ekDigest, err := evidence.HostEKDigest(req.EKPublic); err != nil || ekDigest == digest {
		return zero, &errs.Detail{Err: ErrVTPMEKInvalidRequest, Detail: "vTPM EK is the host EK"}
	}
	return digest, nil
}

// vtpmSubjectDirectoryAttributes encodes the subjectDirectoryAttributes
// extension of EK Credential Profile §3.2 carrying tcg-at-tpmSpecification.
// isTCGIDCode reports whether s is "id:" and eight upper-case hex digits,
// the form the TCG attributes tpmManufacturer and tpmVersion take.
// snapshotVTPMEKRequest returns a deep copy of req: its keys are
// re-parsed from their SubjectPublicKeyInfo and its byte slices cloned, so
// nothing the caller holds is shared with the pending challenge.
func snapshotVTPMEKRequest(req *VTPMEKRequest) (*VTPMEKRequest, error) {
	cp := *req
	var err error
	if cp.EKPublic, err = clonePublicKey(req.EKPublic); err != nil {
		return nil, &errs.Joined{Lead: ErrVTPMEKInvalidRequest, Detail: "vTPM EK", Cause: err}
	}
	if cp.HostEKPublic, err = clonePublicKey(req.HostEKPublic); err != nil {
		return nil, &errs.Joined{Lead: ErrVTPMEKInvalidRequest, Detail: "host EK", Cause: err}
	}
	cp.ActivationKeyPublic = bytes.Clone(req.ActivationKeyPublic)
	cp.HostActivationKeyPublic = bytes.Clone(req.HostActivationKeyPublic)
	return &cp, nil
}

// clonePublicKey returns a copy of pub that shares no memory with it.
func clonePublicKey(pub crypto.PublicKey) (crypto.PublicKey, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return x509.ParsePKIXPublicKey(der)
}

func isTCGIDCode(s string) bool {
	digits, ok := strings.CutPrefix(s, tcgManufacturerCodePrefix)
	if !ok || len(digits) != tcgManufacturerCodeDigits {
		return false
	}
	for _, d := range digits {
		if (d < '0' || d > '9') && (d < 'A' || d > 'F') {
			return false
		}
	}
	return true
}

func vtpmSubjectDirectoryAttributes(level, revision int) (pkix.Extension, error) {
	spec, err := asn1.Marshal(TCGTPMSpecification{Family: "2.0", Level: level, Revision: revision})
	if err != nil {
		return pkix.Extension{}, &errs.Joined{Lead: ErrTCGExtensionEncoding, Detail: "tpm specification", Cause: err}
	}
	type attribute struct {
		Type   asn1.ObjectIdentifier
		Values []asn1.RawValue `asn1:"set"`
	}
	value, err := asn1.Marshal([]attribute{{
		Type:   OIDTCGAttributeTPMSpecification,
		Values: []asn1.RawValue{{FullBytes: spec}},
	}})
	if err != nil {
		return pkix.Extension{}, &errs.Joined{Lead: ErrTCGExtensionEncoding, Detail: "subject directory attributes", Cause: err}
	}
	return pkix.Extension{Id: oidSubjectDirectoryAttributes, Value: value}, nil
}
