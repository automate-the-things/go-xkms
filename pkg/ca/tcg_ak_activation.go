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
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// ErrVTPMAKVirtualPolicyMissing is returned when the AK certificate signed
// for a virtual TPM lacks the virtual TPM policy
// (evidence.OIDVirtualTPMPolicy): such a certificate could pass for a
// platform TPM's, so it is never stored or returned.
var ErrVTPMAKVirtualPolicyMissing = errors.New("ca: vTPM AK certificate lacks the virtual TPM policy")

// virtualAKCommonNamePrefix comes before the EK certificate's common name in
// the common name of a virtual TPM's AK certificate.
const virtualAKCommonNamePrefix = "ak-"

// virtualTPMProfile adds the virtual TPM policy to the policies of the
// profile it wraps.
type virtualTPMProfile struct {
	ProfileProvider
}

// Apply applies the wrapped profile and then adds the virtual TPM policy.
func (p virtualTPMProfile) Apply(template *x509.Certificate, request *CertificateRequest) error {
	if err := p.ProfileProvider.Apply(template, request); err != nil {
		return err
	}
	template.Policies = append(slices.Clone(template.Policies), evidence.OIDVirtualTPMPolicy)
	return nil
}

// ValidateTemplate passes the finished template, the virtual TPM policy
// included, to the wrapped profile when that one validates templates.
func (p virtualTPMProfile) ValidateTemplate(template *x509.Certificate) error {
	if validator, ok := p.ProfileProvider.(TemplateValidator); ok {
		return validator.ValidateTemplate(template)
	}
	return nil
}

// requireAKPolicies refuses a signed AK certificate without one of the policies
// the CA has to assert in it: the two TCG residency policies, whose absence is
// ErrTCGMandatoryExtension, and for a virtual TPM's key the virtual TPM policy,
// whose absence is ErrVTPMAKVirtualPolicyMissing. It reads the parsed
// certificate, because a profile can write the certificatePolicies extension
// itself and crypto/x509 then drops the policies of the template.
func requireAKPolicies(cert *x509.Certificate, virtual bool) error {
	if virtual && !evidence.HasVirtualTPMPolicy(cert) {
		return &errs.Detail{Err: ErrVTPMAKVirtualPolicyMissing, Detail: "certificate " + cert.Subject.CommonName}
	}
	for _, required := range []struct {
		name   string
		policy x509.OID
	}{
		{"tcg-cap-verifiedTPMResidency", TCGVerifiedTPMResidencyPolicy},
		{"tcg-cap-verifiedTPMRestricted", TCGVerifiedTPMRestrictedPolicy},
	} {
		if !slices.ContainsFunc(cert.Policies, required.policy.Equal) {
			return &errs.Detail{
				Err:    ErrTCGMandatoryExtension,
				Detail: "ak certificate " + cert.Subject.CommonName + " lacks the policy " + required.name,
			}
		}
	}
	return nil
}

// virtualAKRequest returns the copy of request the profile of a virtual TPM's
// AK certificate gets. It carries subject, which the CA wrote, and no
// alternative names in any of the forms a request can hold them, so a profile
// that copies names from the request copies none the caller chose.
func virtualAKRequest(request *CertificateRequest, subject pkix.Name) *CertificateRequest {
	cp := *request
	cp.Subject = Subject{
		CommonName:         subject.CommonName,
		OrganizationalUnit: firstOrEmpty(subject.OrganizationalUnit),
	}
	cp.SANS = nil
	cp.PermanentID, cp.SPIFFETrustDomain, cp.SPIFFEName = "", "", ""
	isSAN := func(extension pkix.Extension) bool { return extension.Id.Equal(oidSubjectAltNameExt) }
	cp.ExtraExtensions = slices.DeleteFunc(slices.Clone(request.ExtraExtensions), isSAN)
	cp.CSRExtensions = slices.DeleteFunc(slices.Clone(request.CSRExtensions), isSAN)
	return &cp
}

// snapshotAKRequest returns a copy of request that shares no field an AK
// certificate is made from, or a profile reads, with the caller's: the
// alternative names, the key usages, the extensions, the TPM specification
// and the external issuer certificate, which is parsed again from its
// encoding. Signer and KeyAttributes stay the caller's: a signer cannot be
// copied, and an AK certificate is made from no key attributes.
func snapshotAKRequest(request *CertificateRequest) (*CertificateRequest, error) {
	cp := *request
	if request.SANS != nil {
		sans := *request.SANS
		sans.DNS = slices.Clone(sans.DNS)
		sans.IPs = slices.Clone(sans.IPs)
		sans.Email = slices.Clone(sans.Email)
		sans.URIs = slices.Clone(sans.URIs)
		if sans.HardwareModuleName != nil {
			module := *sans.HardwareModuleName
			module.HWType = slices.Clone(module.HWType)
			sans.HardwareModuleName = &module
		}
		cp.SANS = &sans
	}
	cp.ExtKeyUsage = slices.Clone(request.ExtKeyUsage)
	cp.ExtraExtensions = cloneExtensions(request.ExtraExtensions)
	cp.CSRExtensions = cloneExtensions(request.CSRExtensions)
	if request.TPMSpecification != nil {
		specification := *request.TPMSpecification
		cp.TPMSpecification = &specification
	}
	if request.IssuerCert != nil {
		// The parsed certificate keeps slices of its input.
		issuer, err := x509.ParseCertificate(slices.Clone(request.IssuerCert.Raw))
		if err != nil {
			return nil, &errs.Joined{Lead: ErrInvalidCertificate, Detail: "external issuer certificate", Cause: err}
		}
		cp.IssuerCert = issuer
	}
	return &cp, nil
}

// cloneExtensions copies extensions with their identifiers and values.
func cloneExtensions(extensions []pkix.Extension) []pkix.Extension {
	cp := slices.Clone(extensions)
	for i := range cp {
		cp[i].Id = slices.Clone(cp[i].Id)
		cp[i].Value = slices.Clone(cp[i].Value)
	}
	return cp
}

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
//     TPM-manufacturer trust anchors; with none configured it refuses. An EK
//     certificate with the virtual TPM policy is verified against this CA's
//     own endorsement intermediate alone, never against those anchors; it
//     must be of request.TenantID and not revoked.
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
	// The certificate is issued for the request as it is judged here: the
	// caller may change its own before completion.
	request, err := snapshotAKRequest(request)
	if err != nil {
		return nil, err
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
	if evidence.HasVirtualTPMPolicy(ekCert) {
		err = ca.verifyVirtualEKCertificate(ctx, ekCert, request.TenantID)
	} else {
		err = ca.verifyEKCertificateChain(ekCert, ekIntermediates)
	}
	if err != nil {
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
		akEK: newVerifiedEK(ekCert),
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
// sign and store the AK certificate with both TCG residency OIDs. When the EK
// BeginAKActivation verified is a virtual TPM's, the certificate also carries
// the virtual TPM policy and a subject the CA wrote.
//
// tenantID must be the tenant that began the activation. Every attempt of that
// tenant removes the pending activation, successful or not: an activation
// completes at most once, and a wrong secret ends it. An attempt of another
// tenant leaves it for its owner.
//
// Returns ErrTCGActivationSecretRequired if activationID or activatedSecret
// is empty, ErrTCGEnrollmentNotFound if no pending activation of tenantID
// has that id (unknown, already completed or replayed),
// ErrTCGEnrollmentExpired past its deadline,
// ErrTCGActivationSecretMismatch if the secret does not match, and
// ErrCertificateRevoked if the virtual TPM's EK certificate was revoked since
// the activation began.
//
// Thread-safe: Yes
func (ca *CA) CompleteAKActivation(ctx context.Context, activationID string, activatedSecret []byte, tenantID string) (*x509.Certificate, error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	if activationID == "" || len(activatedSecret) == 0 {
		return nil, ErrTCGActivationSecretRequired
	}

	pending := ca.pendingAKActivations.takeForTenant(activationID, tenantID)
	if pending == nil || pending.akPublicKey == nil {
		return nil, ErrTCGEnrollmentNotFound
	}
	if !time.Now().Before(pending.expiresAt) {
		return nil, ErrTCGEnrollmentExpired
	}

	presented := sha256.Sum256(activatedSecret)
	if subtle.ConstantTimeCompare(presented[:], pending.secretDigest[:]) != 1 {
		return nil, ErrTCGActivationSecretMismatch
	}

	if pending.akEK != nil && pending.akEK.virtual {
		if err := ca.checkVirtualEKNotRevoked(ctx, pending.akEK.serial); err != nil {
			return nil, err
		}
	}

	return ca.issueAKCertificateNamingEK(ctx, pending.request, pending.akPublicKey, pending.akEK)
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

// akNamePrefix is the object-store key prefix of the claims on the names AK
// certificates are stored under, "ak-name/<sha256-hex of the name>.json", in
// the store the revocations and the certificate tenants are in.
const akNamePrefix = "ak-name/"

// akNameClaimAttempts bounds how often claimAKName starts again after
// another CA process changed the claim between its read and its write.
const akNameClaimAttempts = 8

// errAKNameContended is the cause when every attempt of claimAKName lost to
// another writer.
var errAKNameContended = errors.New("the claim on the ak certificate name kept changing")

// persistedAKName is a tenant's claim on the name of an AK certificate.
// Serial is the certificate the claim was last taken for. Replaces has the
// earlier certificates of the tenant that one may still find stored under the
// name: the claim is taken before the certificate is stored, and that write
// can fail.
type persistedAKName struct {
	Serial   string   `json:"serial"`
	TenantID string   `json:"tenant_id"`
	Replaces []string `json:"replaces,omitempty"`
}

// names reports whether the claim was taken for the certificate serial or for
// one that replaces it.
func (c *persistedAKName) names(serial *big.Int) bool {
	text := serial.Text(10)
	return c.Serial == text || slices.Contains(c.Replaces, text)
}

// akNameStorageKey returns the object-store key of the claim on name. A name
// may hold any character, so the key has its digest.
func akNameStorageKey(name string) string {
	digest := sha256.Sum256([]byte(name))
	return akNamePrefix + hex.EncodeToString(digest[:]) + ".json"
}

// akNameInUseError refuses a name another tenant has. The tenant is not
// named: the caller is another one.
func akNameInUseError() error {
	return &errs.Detail{Err: ErrCertificateAlreadyExists, Detail: "the name of the ak certificate is in use"}
}

// claimAKName takes name for the AK certificate serial of tenantID, in one
// conditional write that every CA process over the store sees. The tenant's
// own earlier claim is taken over; another tenant's refuses with
// ErrCertificateAlreadyExists. replaces is the serial of the tenant's
// certificate stored under name, or nil. The claim keeps naming it, and the
// certificate of the claim it takes over, until the next one is taken.
//
// A CA without a revocation store shares no records with another process: the
// issuance lock is enough for it, and no claim is taken.
func (ca *CA) claimAKName(ctx context.Context, name string, serial, replaces *big.Int, tenantID string) error {
	if ca.revocationStore == nil {
		return nil
	}
	key := akNameStorageKey(name)
	next := persistedAKName{Serial: serial.Text(10), TenantID: tenantID}
	if replaces != nil {
		next.Replaces = []string{replaces.Text(10)}
	}
	claim, err := json.Marshal(next)
	if err != nil {
		return &errs.Wrapped{Msg: "ca: marshal ak name claim", Err: err}
	}
	for range akNameClaimAttempts {
		stored, err := ca.revocationStore.PutIfAbsent(ctx, key, claim)
		if err != nil {
			return &errs.Wrapped{Msg: "ca: persist ak name claim", Err: err}
		}
		if stored {
			return nil
		}
		current, held, err := ca.akNameClaim(ctx, key)
		if err != nil {
			return err
		}
		if held == nil {
			continue // released since
		}
		if held.TenantID != tenantID {
			return akNameInUseError()
		}
		swapper, ok := ca.revocationStore.(storage.CompareAndSwapper)
		if !ok {
			return &errs.Wrapped{Msg: "ca: take over ak name claim", Err: storage.ErrCompareAndSwapUnsupported}
		}
		over := next
		if replaces == nil || held.Serial != replaces.Text(10) {
			over.Replaces = append(slices.Clone(next.Replaces), held.Serial)
		}
		takeover, err := json.Marshal(over)
		if err != nil {
			return &errs.Wrapped{Msg: "ca: marshal ak name claim", Err: err}
		}
		swapped, _, err := swapper.CompareAndSwap(ctx, key, current, takeover)
		if err != nil {
			return &errs.Wrapped{Msg: "ca: take over ak name claim", Err: err}
		}
		if swapped {
			return nil
		}
	}
	return &errs.Wrapped{Msg: "ca: claim ak name", Err: errAKNameContended}
}

// releaseAKName ends the claim on name when it is still the one taken for
// serial. A claim taken over since, or a name without one (every certificate
// that is no AK's), is left as it is.
func (ca *CA) releaseAKName(ctx context.Context, name string, serial *big.Int) error {
	if ca.revocationStore == nil {
		return nil
	}
	key := akNameStorageKey(name)
	current, held, err := ca.akNameClaim(ctx, key)
	if err != nil {
		return err
	}
	if held == nil || held.Serial != serial.Text(10) {
		return nil
	}
	deleter, ok := ca.revocationStore.(storage.CompareAndDeleter)
	if !ok {
		return &errs.Wrapped{Msg: "ca: release ak name claim", Err: storage.ErrCompareAndDeleteUnsupported}
	}
	if _, err := deleter.CompareAndDelete(ctx, key, current); err != nil {
		return &errs.Wrapped{Msg: "ca: release ak name claim", Err: err}
	}
	return nil
}

// akNameClaim reads the claim stored under key, with its stored form. It
// returns nil when there is none.
func (ca *CA) akNameClaim(ctx context.Context, key string) ([]byte, *persistedAKName, error) {
	data, err := ca.revocationStore.Get(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, &errs.Wrapped{Msg: "ca: read ak name claim", Err: err}
	}
	claim := &persistedAKName{}
	if err := json.Unmarshal(data, claim); err != nil {
		return nil, nil, &errs.Wrapped{Msg: "ca: decode ak name claim", Err: err}
	}
	return data, claim, nil
}
