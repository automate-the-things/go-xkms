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

package xkms

import (
	"context"
	"crypto/x509"
	"encoding/pem"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
)

// getTCGCA returns the CA as a TCGCA provider. Returns ErrNotConfigured if
// no CA is wired, or ErrNotSupported if the CA does not support TCG operations.
func (s *XKMSService) getTCGCA() (provider.TCGCA, error) {
	ca := s.ca.load()
	if ca == nil {
		return nil, ErrNotConfigured
	}
	tcg, ok := ca.(provider.TCGCA)
	if !ok {
		return nil, ErrNotSupported
	}
	return tcg, nil
}

// IssueEKCertificate issues a TCG Endorsement Key certificate.
func (s *XKMSService) IssueEKCertificate(ctx context.Context, req *transport.IssueEKCertificateRequest) (*transport.IssueEKCertificateResponse, error) {
	if err := requireIdentity(ctx, "issue ek certificate"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNilRequest
	}
	if req.CommonName == "" {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "common name required"}
	}
	if len(req.EKPublicKey) == 0 {
		return nil, &ErrValidation{Sentinel: ErrNilData, Detail: "EK public key required"}
	}

	tcg, err := s.getTCGCA()
	if err != nil {
		return nil, err
	}

	tenant, err := callerTenant(ctx, "issue ek certificate")
	if err != nil {
		return nil, err
	}
	certDER, err := tcg.IssueEKCertificateRaw(ctx, req.CommonName, req.Organization, req.EKPublicKey, tenant)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "issue ek certificate", Err: err}
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	return &transport.IssueEKCertificateResponse{
		CertificateDER: certDER,
		CertificatePEM: certPEM,
		SerialNumber:   serialFromDER(certDER),
	}, nil
}

// Disabled by owner ruling 2026: the standalone AK certificate command issues without TPM-residency proof (#3013).
//
// // IssueAKCertificate issues a TCG Attestation Key certificate.
// func (s *XKMSService) IssueAKCertificate(ctx context.Context, req *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error) {
//	if req == nil {
//		return nil, ErrNilRequest
//	}
//	if req.CommonName == "" {
//		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "common name required"}
//	}
//	if len(req.PublicKey) == 0 {
//		return nil, &ErrValidation{Sentinel: ErrNilData, Detail: "public key required"}
//	}
//
//	tcg, err := s.getTCGCA()
//	if err != nil {
//		return nil, err
//	}
//
//	certDER, err := tcg.IssueAKCertificateRaw(ctx, req.CommonName, req.Organization, req.PublicKey, callerTenant(ctx))
//	if err != nil {
//		return nil, &ErrCAOperation{Operation: "issue ak certificate", Err: err}
//	}
//
//	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
//
//	return &transport.IssueAKCertificateResponse{
//		CertificateDER: certDER,
//		CertificatePEM: certPEM,
//		SerialNumber:   serialFromDER(certDER),
//	}, nil
// }

// IssueAKCertificate is kept because transport.Servicer declares it. The
// standalone AK certificate command is disabled (owner ruling 2026, #3013),
// so it answers transport.ErrMethodNotFound, as an absent verb does.
func (s *XKMSService) IssueAKCertificate(ctx context.Context, _ *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error) {
	if err := requireIdentity(ctx, "issue ak certificate"); err != nil {
		return nil, err
	}
	return nil, transport.ErrMethodNotFound
}

// SignTCGCSR signs a TCG-CSR-IDEVID for device identity enrollment.
func (s *XKMSService) SignTCGCSR(ctx context.Context, req *transport.SignTCGCSRRequest) (*transport.SignTCGCSRResponse, error) {
	if err := requireIdentity(ctx, "sign tcgcsr"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNilRequest
	}
	if req.CommonName == "" {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "common name required"}
	}
	if len(req.TCGCSR) == 0 {
		return nil, &ErrValidation{Sentinel: ErrNilData, Detail: "TCG CSR required"}
	}

	tcg, err := s.getTCGCA()
	if err != nil {
		return nil, err
	}

	tenant, err := callerTenant(ctx, "sign tcg csr")
	if err != nil {
		return nil, err
	}
	iakDER, idevidDER, err := tcg.SignTCGCSRIDevIDRaw(ctx, req.CommonName, req.Organization, req.TCGCSR, tenant)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "sign tcg csr", Err: err}
	}

	return &transport.SignTCGCSRResponse{
		IAKCertDER:    iakDER,
		IDevIDCertDER: idevidDER,
	}, nil
}

// EnrollDevice performs complete TCG device enrollment.
func (s *XKMSService) EnrollDevice(ctx context.Context, req *transport.EnrollDeviceRequest) (*transport.EnrollDeviceResponse, error) {
	if err := requireIdentity(ctx, "enroll device"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNilRequest
	}
	if req.CommonName == "" {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "common name required"}
	}
	if len(req.PackedCSR) == 0 {
		return nil, &ErrValidation{Sentinel: ErrNilData, Detail: "packed CSR required"}
	}

	tcg, err := s.getTCGCA()
	if err != nil {
		return nil, err
	}

	tenant, err := callerTenant(ctx, "enroll device")
	if err != nil {
		return nil, err
	}
	enrollmentID, credBlob, encSecret, err := tcg.EnrollDeviceRaw(
		ctx,
		req.CommonName, req.Organization, req.PackedCSR,
		tenant,
	)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "enroll device", Err: err}
	}

	return &transport.EnrollDeviceResponse{
		EnrollmentID:    enrollmentID,
		CredentialBlob:  credBlob,
		EncryptedSecret: encSecret,
	}, nil
}

// CompleteDeviceEnrollment completes a TCG device enrollment: it issues the
// IAK and IDevID certificates once the secret the device recovered with
// TPM2_ActivateCredential matches the enrollment's challenge.
func (s *XKMSService) CompleteDeviceEnrollment(ctx context.Context, req *transport.CompleteDeviceEnrollmentRequest) (*transport.CompleteDeviceEnrollmentResponse, error) {
	if err := requireIdentity(ctx, "complete device enrollment"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNilRequest
	}
	if req.EnrollmentID == "" {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "enrollment id required"}
	}
	if len(req.ActivatedSecret) == 0 {
		return nil, &ErrValidation{Sentinel: ErrNilData, Detail: "activated secret required"}
	}

	tcg, err := s.getTCGCA()
	if err != nil {
		return nil, err
	}

	tenant, err := callerTenant(ctx, "complete device enrollment")
	if err != nil {
		return nil, err
	}
	iakDER, idevidDER, err := tcg.CompleteDeviceEnrollmentRaw(ctx, req.EnrollmentID, req.ActivatedSecret, tenant)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "complete device enrollment", Err: err}
	}

	return &transport.CompleteDeviceEnrollmentResponse{
		IAKCertDER:    iakDER,
		IDevIDCertDER: idevidDER,
	}, nil
}

// IssueLAKCertificate issues a Local Attestation Key certificate in the
// WebAuthn Level 2 §8.3.1 profile, after verifying the LAK's TPM2_Certify
// evidence against the device's IAK certificate (go-xkms#715).
func (s *XKMSService) IssueLAKCertificate(ctx context.Context, req *transport.IssueLAKCertificateRequest) (*transport.IssueLAKCertificateResponse, error) {
	if err := requireIdentity(ctx, "issue lak certificate"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNilRequest
	}
	if req.TPMManufacturer == "" || req.TPMModel == "" || req.TPMFirmwareVersion == "" {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "TPM manufacturer, model and firmware version required"}
	}
	if len(req.IAKCertificateDER) == 0 {
		return nil, &ErrValidation{Sentinel: ErrNilData, Detail: "IAK certificate required"}
	}
	if len(req.CertifyInfo) == 0 || len(req.Signature) == 0 {
		return nil, &ErrValidation{Sentinel: ErrNilData, Detail: "TPM2_Certify evidence (certify info and signature) required"}
	}
	if len(req.LAKPublicArea) == 0 {
		return nil, &ErrValidation{Sentinel: ErrNilData, Detail: "LAK public area required"}
	}

	tcg, err := s.getTCGCA()
	if err != nil {
		return nil, err
	}

	tenant, err := callerTenant(ctx, "issue lak certificate")
	if err != nil {
		return nil, err
	}
	certDER, err := tcg.IssueLAKCertificateRaw(
		ctx,
		req.TPMManufacturer, req.TPMModel, req.TPMFirmwareVersion,
		req.IAKCertificateDER,
		req.CertifyInfo, req.Signature,
		x509.SignatureAlgorithm(req.SignatureAlgorithm),
		req.LAKPublicArea, req.Nonce,
		tenant,
	)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "issue lak certificate", Err: err}
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	return &transport.IssueLAKCertificateResponse{
		CertificateDER: certDER,
		CertificatePEM: certPEM,
		SerialNumber:   serialFromDER(certDER),
	}, nil
}

// serialFromDER extracts the hex serial number from a DER-encoded certificate.
// Returns empty string if parsing fails.
func serialFromDER(der []byte) string {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return ""
	}
	return cert.SerialNumber.Text(16)
}
