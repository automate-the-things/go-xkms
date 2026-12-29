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

// Package ca implements TCG "TPM 2.0 Keys for Device Identity and
// Attestation" v1.10r9 §6.1.2 step 5b and §6.2.2 step 4b: before the CA
// issues an IAK or IDevID credential it verifies the requesting device's
// endorsement key certificate against a configured pool of TPM-manufacturer
// trust anchors, and that the certificate carries the tcg-kp-EKCertificate
// extended key usage (2.23.133.8.1). TPM2_ActivateCredential (driven
// elsewhere in this package) proves the requester holds the EK private key;
// it says nothing about whether the EK belongs to a genuine TPM, which is
// what this file establishes.
package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TCGConfig holds the CA's TCG TPM 2.0 Keys for Device Identity and
// Attestation settings: the pool of TPM-manufacturer trust anchors the CA
// verifies an endorsement key certificate against before issuing an IAK or
// IDevID credential (TPM 2.0 Keys for Device Identity and Attestation
// v1.10r9 §6.1.2 step 5b, §6.2.2 step 4b).
//
// A nil TCGConfig, or one naming no anchors, is not "skip the check" --
// every EK verification refuses with ErrTCGEKCertUntrusted until at least
// one trust anchor is configured. A CA that never issues TCG credentials can
// leave this unset.
type TCGConfig struct {
	// TrustAnchors configures the TPM-manufacturer root (and, when a
	// manufacturer's chain has one, intermediate -- see the doc comment on
	// ekRootPool) certificates trusted to anchor an EK certificate chain.
	// Reuses pkg/attestation/truststore.Config, the same trust-anchor
	// configuration shape pkg/config.AttestationConfig uses for the "tpm2"
	// attestation format: both ultimately anchor a TPM manufacturer's chain,
	// even though this check runs at a different moment (credential
	// issuance) than attestation-quote verification does.
	TrustAnchors *truststore.Config `yaml:"trust-anchors,omitempty" json:"trust_anchors,omitempty" mapstructure:"trust-anchors"`
}

// ekRootPool loads the configured EK trust anchors as an x509.CertPool
// suitable for use as x509.VerifyOptions.Roots. evidence.StripEKCertificateQuirks is applied
// to every loaded certificate before it is pooled, so a manufacturer root
// with the same critical-SAN encoding quirk as the leaf still chains.
//
// A manufacturer whose EK certificates chain through an intermediate can
// concatenate both certificates into one PEM file named in
// TrustAnchors.ExternalRootPaths: x509.CertPool draws no distinction between
// a self-signed and a non-self-signed entry, so an intermediate placed here
// anchors a chain exactly as a root does.
//
// Returns ErrTCGEKCertUntrusted when c is nil, TrustAnchors is nil, or the
// configured anchors resolve to zero certificates: an EK chain check with no
// configured anchors is a refusal, not a pass.
func (c *TCGConfig) ekRootPool() (*x509.CertPool, error) {
	if c == nil || c.TrustAnchors == nil {
		return nil, &errs.Detail{Err: ErrTCGEKCertUntrusted, Detail: "no ek trust anchors configured"}
	}

	ts, err := truststore.New(c.TrustAnchors)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTCGEKCertUntrusted, Cause: err}
	}
	roots, err := ts.Certificates()
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTCGEKCertUntrusted, Cause: err}
	}
	if len(roots) == 0 {
		return nil, &errs.Detail{Err: ErrTCGEKCertUntrusted, Detail: "no ek trust anchors configured"}
	}

	pool := x509.NewCertPool()
	for _, root := range roots {
		evidence.StripEKCertificateQuirks(root)
		pool.AddCert(root)
	}
	return pool, nil
}

// parseEKCertificateChain parses the endorsement key certificate carried in
// a TCG-CSR-IDEVID's EkCert field together with any intermediates
// concatenated after it, through the evidence primitive
// evidence.ParseEKCertificateChain. A failure is reported as
// ErrTCGInvalidEKCert with the primitive's error as its cause.
func parseEKCertificateChain(raw []byte) (*x509.Certificate, []*x509.Certificate, error) {
	leaf, intermediates, err := evidence.ParseEKCertificateChain(raw)
	if err != nil {
		return nil, nil, &errs.Joined{Lead: ErrTCGInvalidEKCert, Cause: err}
	}
	return leaf, intermediates, nil
}

// verifyEKCertificateChain verifies an endorsement key certificate's chain
// and its tcg-kp-EKCertificate extended key usage against the CA's
// configured pool of TPM-manufacturer trust anchors, per TPM 2.0 Keys for
// Device Identity and Attestation v1.10r9 §6.1.2 step 5b / §6.2.2 step 4b.
// The check itself is the evidence primitive evidence.VerifyEKCertificate;
// this method supplies the CA's anchors. requestIntermediates carries any
// additional certificates the request supplied alongside the leaf; it may be
// nil.
//
// Returns ErrTCGEKCertUntrusted, with the underlying cause wrapped, when the
// CA has no EK trust anchors configured, the chain does not verify, or the
// leaf lacks the required extended key usage. There is no path that skips
// the check: a CA without configured anchors refuses every EK certificate.
func (ca *CA) verifyEKCertificateChain(leaf *x509.Certificate, requestIntermediates []*x509.Certificate) error {
	if leaf == nil {
		return &errs.Detail{Err: ErrTCGInvalidEKCert, Detail: "nil ek certificate"}
	}
	// A vTPM EK chains to the same endorsement intermediate as a platform
	// EK; only the virtual TPM policy tells them apart. The platform paths
	// that call this keep no virtual classification, so a vTPM EK would
	// enroll as a platform TPM: refuse it. AK activation, which keeps it,
	// verifies a vTPM EK with verifyVirtualEKCertificate.
	if evidence.HasVirtualTPMPolicy(leaf) {
		return &errs.Detail{Err: ErrTCGEKCertUntrusted, Detail: fmt.Sprintf("virtual TPM EK certificate %q is not a platform EK", leaf.Subject.CommonName)}
	}

	var tcgConfig *TCGConfig
	if ca.config != nil {
		tcgConfig = ca.config.TCGConfig
	}

	roots, err := tcgConfig.ekRootPool()
	if err != nil {
		return err
	}

	if err := evidence.VerifyEKCertificate(leaf, requestIntermediates, evidence.EKCertificateOptions{Roots: roots}); err != nil {
		return &errs.Joined{Lead: ErrTCGEKCertUntrusted, Cause: err}
	}
	return nil
}

// refuseVirtualTPMPolicy refuses, with ErrInvalidCertificate, a template that
// would sign the virtual TPM policy (evidence.OIDVirtualTPMPolicy), whether a
// profile set it or an extra certificatePolicies extension names it. The
// policy says that this CA verified a virtual TPM, so only VTPMEKIssuer and
// the AK activation against an EK certificate of that issuer sign it.
func refuseVirtualTPMPolicy(template *x509.Certificate) error {
	if template == nil {
		return nil
	}
	reserved := evidence.HasVirtualTPMPolicy(template)
	for _, id := range template.PolicyIdentifiers {
		reserved = reserved || evidence.OIDVirtualTPMPolicy.EqualASN1OID(id)
	}
	for _, ext := range template.ExtraExtensions {
		if !ext.Id.Equal(oidCertificatePoliciesExt) {
			continue
		}
		named, err := namesVirtualTPMPolicy(ext.Value)
		if err != nil {
			return &errs.Joined{Lead: ErrInvalidCertificate, Detail: "certificatePolicies extension", Cause: err}
		}
		reserved = reserved || named
	}
	if reserved {
		return &errs.Detail{Err: ErrInvalidCertificate, Detail: "the virtual TPM policy is reserved for the certificates of a virtual TPM this CA verified"}
	}
	return nil
}

// oidCertificatePoliciesExt is id-ce-certificatePolicies (RFC 5280 §4.2.1.4).
var oidCertificatePoliciesExt = asn1.ObjectIdentifier{2, 5, 29, 32}

// namesVirtualTPMPolicy reports whether the certificatePolicies extension
// value names the virtual TPM policy. The policy identifiers are compared in
// their encoded form, since asn1.ObjectIdentifier cannot hold every arc a
// policy of another authority may have.
func namesVirtualTPMPolicy(value []byte) (bool, error) {
	want, err := evidence.OIDVirtualTPMPolicy.MarshalBinary()
	if err != nil {
		return false, err
	}
	var policies []struct {
		ID         asn1.RawValue
		Qualifiers asn1.RawValue `asn1:"optional"`
	}
	rest, err := asn1.Unmarshal(value, &policies)
	if err != nil {
		return false, err
	}
	if len(rest) > 0 {
		return false, asn1.SyntaxError{Msg: "trailing data"}
	}
	for _, policy := range policies {
		if policy.ID.Class == asn1.ClassUniversal && policy.ID.Tag == asn1.TagOID && bytes.Equal(policy.ID.Bytes, want) {
			return true, nil
		}
	}
	return false, nil
}

// verifyVirtualEKCertificate verifies the EK certificate of a virtual TPM for
// an AK activation of tenantID. The one anchor is this CA's endorsement
// intermediate, with no intermediates of the request: a TPM manufacturer
// issues no EK certificate for a virtual TPM of this CA's hosts. The
// certificate must carry the virtual TPM policy and the subject the vTPM EK
// issuer writes, must have a record of its issue for tenantID, which may not
// be empty, must have the record VTPMEKIssuer writes once it has verified the
// host, and must not be revoked. The policy and the tenant alone do not show
// that a host was verified: any certificate the endorsement intermediate
// signs can carry them.
//
// Returns ErrTCGEKCertUntrusted when the CA has no endorsement intermediate or
// the certificate is not one it issued for a virtual TPM of tenantID on a
// verified host, and ErrCertificateRevoked when it is revoked. A record or a
// revocation that cannot be read refuses.
func (ca *CA) verifyVirtualEKCertificate(ctx context.Context, leaf *x509.Certificate, tenantID string) error {
	if !evidence.HasVirtualTPMPolicy(leaf) {
		return &errs.Detail{Err: ErrTCGEKCertUntrusted, Detail: "the ek certificate carries no virtual TPM policy"}
	}
	endorsement, err := ca.EndorsementIssuerCertificate()
	if err != nil {
		return &errs.Joined{Lead: ErrTCGEKCertUntrusted, Detail: "endorsement intermediate", Cause: err}
	}
	roots := x509.NewCertPool()
	roots.AddCert(endorsement)
	if err := evidence.VerifyEKCertificate(leaf, nil, evidence.EKCertificateOptions{Roots: roots}); err != nil {
		return &errs.Joined{Lead: ErrTCGEKCertUntrusted, Detail: "virtual TPM ek certificate", Cause: err}
	}
	if _, _, err := evidence.ParseVirtualTPMSubject(leaf.Subject.CommonName); err != nil {
		return &errs.Joined{Lead: ErrTCGEKCertUntrusted, Detail: "virtual TPM ek certificate", Cause: err}
	}

	if tenantID == "" {
		return &errs.Joined{Lead: ErrTCGEKCertUntrusted, Detail: "virtual TPM ek certificate", Cause: ErrTenantRequired}
	}
	owner, err := ca.certTenantRecord(ctx, leaf.SerialNumber)
	if err != nil {
		return &errs.Joined{Lead: ErrTCGEKCertUntrusted, Detail: "tenant of the virtual TPM ek certificate", Cause: err}
	}
	if owner == nil || owner.Serial != leaf.SerialNumber.Text(10) {
		return &errs.Detail{Err: ErrTCGEKCertUntrusted, Detail: "no tenant is recorded for the virtual TPM ek certificate"}
	}
	if owner.TenantID != tenantID {
		// The owner is not named: the caller is another tenant.
		return &errs.Detail{Err: ErrTCGEKCertUntrusted, Detail: "the virtual TPM ek certificate was not issued for the request's tenant"}
	}
	if err := ca.checkVirtualEKCeremony(ctx, leaf, tenantID); err != nil {
		return err
	}
	return ca.checkVirtualEKNotRevoked(ctx, leaf.SerialNumber)
}

// checkVirtualEKNotRevoked refuses the EK certificate of a virtual TPM that is
// revoked, or whose revocation cannot be read.
func (ca *CA) checkVirtualEKNotRevoked(ctx context.Context, serial *big.Int) error {
	if serial == nil {
		return &errs.Detail{Err: ErrTCGEKCertUntrusted, Detail: "the virtual TPM ek certificate has no serial number"}
	}
	revoked, err := ca.lookupRevocation(ctx, serial)
	if err != nil {
		return &errs.Joined{Lead: ErrTCGEKCertUntrusted, Detail: "revocation of the virtual TPM ek certificate", Cause: err}
	}
	if revoked != nil {
		return &errs.Detail{Err: ErrCertificateRevoked, Detail: "virtual TPM ek certificate " + serial.Text(16)}
	}
	return nil
}

// virtualEKPrefix is the object-store key prefix of the records of the EK
// certificates VTPMEKIssuer issued, "vtpm-ek/<serial-decimal>.json", in the
// store the revocations and the certificate tenants are in.
const virtualEKPrefix = "vtpm-ek/"

// persistedVirtualEK records that VTPMEKIssuer issued an EK certificate for a
// virtual TPM of TenantID after it verified the host. SHA256 is the digest of
// the certificate's DER encoding in hexadecimal, so the record holds for that
// one certificate and not for another of the same serial number.
type persistedVirtualEK struct {
	Serial   string `json:"serial"`
	TenantID string `json:"tenant_id"`
	SHA256   string `json:"sha256"`
}

// virtualEKStorageKey returns the object-store key of the record of the
// virtual TPM EK certificate with serial.
func virtualEKStorageKey(serial *big.Int) string {
	return virtualEKPrefix + serial.Text(10) + ".json"
}

// newVirtualEKRecord returns the record of cert issued for tenantID.
func newVirtualEKRecord(cert *x509.Certificate, tenantID string) persistedVirtualEK {
	digest := sha256.Sum256(cert.Raw)
	return persistedVirtualEK{
		Serial:   cert.SerialNumber.Text(10),
		TenantID: tenantID,
		SHA256:   hex.EncodeToString(digest[:]),
	}
}

// recordVirtualEK records that cert is the EK certificate of a virtual TPM of
// tenantID whose host was verified. Only VTPMEKIssuer calls it: AK activation
// takes the record as the proof of that verification.
func (ca *CA) recordVirtualEK(ctx context.Context, cert *x509.Certificate, tenantID string) error {
	buf, err := json.Marshal(newVirtualEKRecord(cert, tenantID))
	if err != nil {
		return &errs.Wrapped{Msg: "ca: marshal virtual TPM ek record", Err: err}
	}
	if err := ca.revocationStore.Put(ctx, virtualEKStorageKey(cert.SerialNumber), buf); err != nil {
		return &errs.Wrapped{Msg: "ca: persist virtual TPM ek record", Err: err}
	}
	return nil
}

// checkVirtualEKCeremony refuses the EK certificate of a virtual TPM that
// VTPMEKIssuer has no record of for tenantID, or whose record cannot be read.
func (ca *CA) checkVirtualEKCeremony(ctx context.Context, leaf *x509.Certificate, tenantID string) error {
	data, err := ca.revocationStore.Get(ctx, virtualEKStorageKey(leaf.SerialNumber))
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return &errs.Joined{Lead: ErrTCGEKCertUntrusted, Detail: "record of the virtual TPM ek certificate", Cause: err}
	}
	var rec persistedVirtualEK
	if err == nil {
		if err := json.Unmarshal(data, &rec); err != nil {
			return &errs.Joined{Lead: ErrTCGEKCertUntrusted, Detail: "record of the virtual TPM ek certificate", Cause: err}
		}
	}
	if rec != newVirtualEKRecord(leaf, tenantID) {
		return &errs.Detail{Err: ErrTCGEKCertUntrusted, Detail: "the virtual TPM ek certificate was not issued for a verified host"}
	}
	return nil
}
