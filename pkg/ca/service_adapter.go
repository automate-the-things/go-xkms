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
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
)

// Compile-time assertions: *CA satisfies both provider.CA and provider.TCGCA.
var (
	_ provider.CA    = (*CA)(nil)
	_ provider.TCGCA = (*CA)(nil)
)

// SignCSRRaw signs a CSR using only primitive parameter types. This method
// satisfies the provider.CA interface, enabling pkg/xkms/servicer_ca.go to
// call CA methods via the typed provider.CA interface without importing
// ca types (breaking the import cycle between pkg/xkms and pkg/ca).
//
// If profile and validityDays are both zero-values, CA defaults are used.
// tenantID is the caller's tenant, which the certificate carries as its
// subject's first organizational unit (StampTenant).
//
// Thread-safe: Yes
func (ca *CA) SignCSRRaw(ctx context.Context, csrPEM []byte, profile string, validityDays int, tenantID string) (*x509.Certificate, error) {
	return ca.SignCSR(ctx, csrPEM, &SignOptions{
		Profile:      profile,
		ValidityDays: validityDays,
		TenantID:     tenantID,
	})
}

// SignCSRWithSPIFFE signs a CSR and optionally stamps a tenant-scoped SPIFFE
// URI SAN onto the issued certificate. When trustDomain and tenantID are both
// non-empty, the SAN spiffe://<tenantID>/<kind>/<name> is
// appended (kind defaults to "user", name defaults to the subject CN). When
// either is empty, this is identical to SignCSRRaw.
//
// This satisfies the provider.CA interface so pkg/xkms can request SPIFFE-bound
// certificates without importing ca types.
//
// Thread-safe: Yes
func (ca *CA) SignCSRWithSPIFFE(ctx context.Context, csrPEM []byte, profile string, validityDays int, trustDomain, tenantID, kind, name string) (*x509.Certificate, error) {
	opts := &SignOptions{
		Profile:           profile,
		ValidityDays:      validityDays,
		SPIFFETrustDomain: trustDomain,
		TenantID:          tenantID,
		SPIFFEKind:        kind,
		SPIFFEName:        name,
	}
	return ca.SignCSR(ctx, csrPEM, opts)
}

// IssueCertificateRaw issues a certificate using only primitive parameter types,
// enabling cross-package duck typing without importing ca types.
//
// sans entries use prefix notation: "DNS:example.com", "IP:1.2.3.4",
// "Email:user@example.com", "URI:https://example.com". Entries without
// a recognized prefix are treated as DNS names.
//
// tenantID ("" for the system/platform scope) is recorded as the issued
// certificate's owning tenant, exactly as SignCSRWithSPIFFE's tenantID is
// for a CSR-signed certificate (both route through signCSR, the single
// recording site); CertificateTenant reads it back for RevokeCertificate's
// ownership check (go-xkms#1229).
//
// Returns the issued certificate PEM, chain PEM, private key PEM (if generated),
// and the hex-encoded serial number.
//
// Thread-safe: Yes
func (ca *CA) IssueCertificateRaw(
	ctx context.Context,
	commonName, organization string,
	sans []string,
	validityDays int,
	profile, algorithm, tenantID string,
) (certPEM, chainPEM, keyPEM []byte, serialHex string, err error) {

	request := &CertificateRequest{
		Subject: Subject{
			CommonName:   commonName,
			Organization: organization,
		},
		Valid:    validityDays,
		TenantID: tenantID,
	}

	// Parse SANs from prefix notation into structured form.
	if len(sans) > 0 {
		sanStruct := parseSANStrings(sans)
		request.SANS = sanStruct
	}

	issued, err := ca.IssueCertificateWithProfile(ctx, request, profile)
	if err != nil {
		return nil, nil, nil, "", err
	}

	// Build chain PEM from CA certificate PEM (the CA bundle).
	chain := issued.CACertificatePEM
	if len(chain) == 0 {
		chain = issued.ChainPEM
	}

	serial := ""
	if issued.SerialNumber != nil {
		serial = issued.SerialNumber.Text(16)
	}

	return issued.CertificatePEM, chain, issued.PrivateKeyPEM, serial, nil
}

// parseSANStrings parses SAN entries from prefix notation into a
// SubjectAlternativeNames struct. Supported prefixes: DNS:, IP:, Email:, URI:.
// Entries without a prefix are classified as DNS names if they don't parse
// as IP addresses.
func parseSANStrings(sans []string) *SubjectAlternativeNames {
	s := &SubjectAlternativeNames{}

	for _, san := range sans {
		switch {
		case strings.HasPrefix(san, "DNS:"):
			s.DNS = append(s.DNS, strings.TrimPrefix(san, "DNS:"))
		case strings.HasPrefix(san, "IP:"):
			s.IPs = append(s.IPs, strings.TrimPrefix(san, "IP:"))
		case strings.HasPrefix(san, "Email:"):
			s.Email = append(s.Email, strings.TrimPrefix(san, "Email:"))
		case strings.HasPrefix(san, "URI:"):
			s.URIs = append(s.URIs, strings.TrimPrefix(san, "URI:"))
		default:
			// No prefix: if it parses as IP, use as IP; otherwise DNS.
			if ip := net.ParseIP(san); ip != nil {
				s.IPs = append(s.IPs, san)
			} else {
				s.DNS = append(s.DNS, san)
			}
		}
	}

	return s
}

// GetCACertificatePEM returns the CA certificate in PEM-encoded format.
// This is a convenience method for service layer callers that need PEM
// without importing ca types.
//
// Thread-safe: Yes
func (ca *CA) GetCACertificatePEM() ([]byte, error) {
	cert, err := ca.CACertificate()
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	}), nil
}

// IssueEKCertificateRaw issues an EK certificate using primitive types.
// ekPubDER is DER-encoded public key bytes. tenantID is the caller's tenant.
// Thread-safe: Yes
func (ca *CA) IssueEKCertificateRaw(ctx context.Context, commonName, organization string, ekPubDER []byte, tenantID string) (certDER []byte, err error) {
	pubKey, err := x509.ParsePKIXPublicKey(ekPubDER)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "parse EK public key", Err: err}
	}

	request := &CertificateRequest{
		Subject: Subject{
			CommonName:   commonName,
			Organization: organization,
		},
		TenantID: tenantID,
	}

	cert, err := ca.IssueEKCertificate(ctx, request, pubKey)
	if err != nil {
		return nil, err
	}

	return cert.Raw, nil
}

// Disabled by owner ruling 2026: the standalone AK certificate command issues without TPM-residency proof (#3013).
// // IssueAKCertificateRaw issues an AK certificate using primitive types.
// // pubDER is DER-encoded public key bytes. tenantID is the caller's tenant.
// // Thread-safe: Yes
// func (ca *CA) IssueAKCertificateRaw(ctx context.Context, commonName, organization string, pubDER []byte, tenantID string) (certDER []byte, err error) {
//	pubKey, err := x509.ParsePKIXPublicKey(pubDER)
//	if err != nil {
//		return nil, &errs.Wrapped{Msg: "parse AK public key", Err: err}
//	}
//
//	request := &CertificateRequest{
//		Subject: Subject{
//			CommonName:   commonName,
//			Organization: organization,
//		},
//		TenantID: tenantID,
//	}
//
//	cert, err := ca.IssueAKCertificate(ctx, request, pubKey)
//	if err != nil {
//		return nil, err
//	}
//
//	return cert.Raw, nil
// }

// errAKRawRefused is IssueAKCertificateRaw's refusal: it matches both
// ErrAKProfileRefused (#3013) and ErrTCGAKResidencyRequired (go-xkms#2859).
var errAKRawRefused = fmt.Errorf("%w: %w", ErrAKProfileRefused, ErrTCGAKResidencyRequired)

// IssueAKCertificateRaw is kept because provider.TCGCA declares it. The
// standalone AK certificate command is disabled (owner ruling 2026, #3013),
// so it issues nothing: an attestation key certificate is issued only through
// device enrollment, whose credential activation against a verified EK proves
// the key is TPM-resident (BeginAKActivation, CompleteAKActivation). The
// refusal matches both ErrAKProfileRefused and ErrTCGAKResidencyRequired, so
// callers that map either sentinel keep their answer (go-xkms#2859).
// Thread-safe: Yes
func (ca *CA) IssueAKCertificateRaw(_ context.Context, _, _ string, _ []byte, _ string) (certDER []byte, err error) {
	if !ca.initialized.Load() {
		return nil, ErrNotInitialized
	}
	return nil, errAKRawRefused
}

// SignTCGCSRIDevIDRaw is the direct TCG-CSR-IDEVID signing route. It is
// refused with ErrTCGActivationRequired: the request carries no proof that
// the IAK is resident in the TPM holding the EK, and TCG DevID v1.00 r12
// §6.1.2 step 9 issues the IAK and IDevID only after the device activates
// the credential challenge. Callers use EnrollDeviceRaw and
// CompleteDeviceEnrollmentRaw instead.
// Thread-safe: Yes
func (ca *CA) SignTCGCSRIDevIDRaw(_ context.Context, _, _ string, _ []byte, _ string) (iakDER, idevidDER []byte, err error) {
	return nil, nil, ErrTCGActivationRequired
}

// EnrollDeviceRaw is the challenge step of TCG device enrollment using
// primitive types. packedCSR is the binary-packed TCG_CSR_IDEVID bytes.
// tenantID is the caller's tenant. It returns the pending enrollment's id
// and the TPM2_MakeCredential challenge; no certificate.
// Thread-safe: Yes
func (ca *CA) EnrollDeviceRaw(ctx context.Context, commonName, organization string, packedCSR []byte, tenantID string) (
	enrollmentID string, credBlob, encSecret []byte, err error,
) {
	request := &CertificateRequest{
		Subject: Subject{
			CommonName:   commonName,
			Organization: organization,
		},
		TenantID: tenantID,
	}

	challenge, err := ca.EnrollDevice(ctx, packedCSR, request)
	if err != nil {
		return "", nil, nil, err
	}

	return challenge.EnrollmentID, challenge.CredentialBlob, challenge.EncryptedSecret, nil
}

// CompleteDeviceEnrollmentRaw is the completion step of TCG device
// enrollment using primitive types: it issues the IAK and IDevID
// certificates once activatedSecret matches the challenge. tenantID is the
// caller's tenant and must be the tenant that started the enrollment.
// Thread-safe: Yes
func (ca *CA) CompleteDeviceEnrollmentRaw(ctx context.Context, enrollmentID string, activatedSecret []byte, tenantID string) (
	iakDER, idevidDER []byte, err error,
) {
	result, err := ca.CompleteDeviceEnrollment(ctx, enrollmentID, activatedSecret, tenantID)
	if err != nil {
		return nil, nil, err
	}
	return result.IAKCertDER, result.IDevIDCertDER, nil
}

// IssueLAKCertificateRaw issues a Local Attestation Key certificate using
// primitive types (go-xkms#715). See provider.TCGCA.IssueLAKCertificateRaw.
// tenantID is the caller's tenant, recorded as the LAK's owner.
// Thread-safe: Yes
func (ca *CA) IssueLAKCertificateRaw(
	ctx context.Context,
	tpmManufacturer, tpmModel, tpmFirmwareVersion string,
	iakCertDER []byte,
	certifyInfo, signature []byte,
	signatureAlgorithm x509.SignatureAlgorithm,
	lakPublicArea, nonce []byte,
	tenantID string,
) (certDER []byte, err error) {
	iakCert, err := x509.ParseCertificate(iakCertDER)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "parse IAK certificate", Err: err}
	}

	request := &CertificateRequest{
		TPMManufacturer:    tpmManufacturer,
		TPMModel:           tpmModel,
		TPMFirmwareVersion: tpmFirmwareVersion,
		TenantID:           tenantID,
	}

	evidence := &LAKCertificationEvidence{
		CertifyInfo:        certifyInfo,
		Signature:          signature,
		SignatureAlgorithm: signatureAlgorithm,
		IAKCertificate:     iakCert,
		LAKPublicArea:      lakPublicArea,
		Nonce:              nonce,
	}

	cert, err := ca.IssueLAKCertificate(ctx, request, evidence)
	if err != nil {
		return nil, err
	}

	return cert.Raw, nil
}
