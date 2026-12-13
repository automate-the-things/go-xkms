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

package grpc

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	pkgca "github.com/jeremyhahn/go-xkms/pkg/ca"
)

// grpcCAMethodIssueEK issues an Endorsement Key certificate.
type grpcCAMethodIssueEK interface {
	IssueEKCertificate(ctx context.Context, req *transport.IssueEKCertificateRequest) (*transport.IssueEKCertificateResponse, error)
}

// grpcCAMethodIssueAK issues an Attestation Key certificate.
type grpcCAMethodIssueAK interface {
	IssueAKCertificate(ctx context.Context, req *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error)
}

type grpcCAMethodChallengeAK interface {
	ChallengeAKCertificate(ctx context.Context, req *transport.ChallengeAKCertificateRequest) (*transport.ChallengeAKCertificateResponse, error)
}

// grpcCAMethodSignTCGCSR signs a TCG-CSR-IDEVID.
type grpcCAMethodSignTCGCSR interface {
	SignTCGCSR(ctx context.Context, req *transport.SignTCGCSRRequest) (*transport.SignTCGCSRResponse, error)
}

// grpcCAMethodEnrollDevice performs full TCG device enrollment.
type grpcCAMethodEnrollDevice interface {
	EnrollDevice(ctx context.Context, req *transport.EnrollDeviceRequest) (*transport.EnrollDeviceResponse, error)
}

// grpcCAMethodIssueLAK issues a Local Attestation Key certificate.
type grpcCAMethodIssueLAK interface {
	IssueLAKCertificate(ctx context.Context, req *transport.IssueLAKCertificateRequest) (*transport.IssueLAKCertificateResponse, error)
}

// IssueEKCertificate issues an Endorsement Key certificate for a TPM.
func (s *Service) IssueEKCertificate(ctx context.Context, req *pb.IssueEKCertificateRequest) (*pb.IssueEKCertificateResponse, error) {
	ca := s.ca
	if ca == nil {
		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
	}

	if err := s.authorize(ctx, auth.ResourceCerts, auth.ActionIssue, ""); err != nil {
		return nil, err
	}

	if req.GetCommonName() == "" {
		return nil, status.Error(codes.InvalidArgument, "common name is required")
	}

	if len(req.GetEkPublicKey()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "EK public key is required")
	}

	issuer, ok := ca.(grpcCAMethodIssueEK)
	if !ok {
		return nil, status.Error(codes.Unavailable, "CA does not support TCG operations")
	}

	resp, err := issuer.IssueEKCertificate(ctx, &transport.IssueEKCertificateRequest{
		CommonName:   req.GetCommonName(),
		Organization: req.GetOrganization(),
		EKPublicKey:  req.GetEkPublicKey(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to issue EK certificate: %v", err)
	}

	return &pb.IssueEKCertificateResponse{
		CertificateDer: resp.CertificateDER,
		CertificatePem: resp.CertificatePEM,
		SerialNumber:   resp.SerialNumber,
	}, nil
}

// ChallengeAKCertificate starts Attestation Key certification: the CA
// verifies the EK chain and the AK public area and returns a
// TPM2_MakeCredential challenge. Nothing is signed.
// akRefusalSentinels maps each AK credential-activation refusal to the
// status a client acts on, as REST distinguishes them: InvalidArgument
// means fix the evidence, PermissionDenied an EK no trusted manufacturer
// vouches for, FailedPrecondition request a new challenge and
// ResourceExhausted retry later.
var akRefusalSentinels = []struct {
	err  error
	code codes.Code
}{
	{pkgca.ErrTCGAKResidencyUnverified, codes.InvalidArgument},
	{pkgca.ErrTCGAKInvalidPublicArea, codes.InvalidArgument},
	{pkgca.ErrTCGMissingEKCert, codes.InvalidArgument},
	{pkgca.ErrTCGInvalidEKCert, codes.InvalidArgument},
	{pkgca.ErrTCGEKCertUntrusted, codes.PermissionDenied},
	{pkgca.ErrTCGAKChallengeUnknown, codes.FailedPrecondition},
	{pkgca.ErrTCGAKChallengeExpired, codes.FailedPrecondition},
	{pkgca.ErrTCGAKActivationFailed, codes.FailedPrecondition},
	{pkgca.ErrTCGAKChallengeLimit, codes.ResourceExhausted},
}

// akRefusalCode returns the status for an AK challenge or activation
// failure; anything that is not a credential refusal stays Internal.
func akRefusalCode(err error) codes.Code {
	for _, entry := range akRefusalSentinels {
		if errors.Is(err, entry.err) {
			return entry.code
		}
	}
	return codes.Internal
}

func (s *Service) ChallengeAKCertificate(ctx context.Context, req *pb.ChallengeAKCertificateRequest) (*pb.ChallengeAKCertificateResponse, error) {
	ca := s.ca
	if ca == nil {
		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
	}

	if err := s.authorize(ctx, auth.ResourceCerts, auth.ActionIssue, ""); err != nil {
		return nil, err
	}

	if req.GetCommonName() == "" {
		return nil, status.Error(codes.InvalidArgument, "common name is required")
	}
	if len(req.GetAkPublicArea()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "ak public area is required")
	}
	if len(req.GetEkCertificate()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "ek certificate is required")
	}

	challenger, ok := ca.(grpcCAMethodChallengeAK)
	if !ok {
		return nil, status.Error(codes.Unavailable, "CA does not support TCG operations")
	}

	resp, err := challenger.ChallengeAKCertificate(ctx, &transport.ChallengeAKCertificateRequest{
		CommonName:    req.GetCommonName(),
		Organization:  req.GetOrganization(),
		AKPublicArea:  req.GetAkPublicArea(),
		EKCertificate: req.GetEkCertificate(),
	})
	if err != nil {
		return nil, wrapWriteError(ctx, s.xkmsService, err, akRefusalCode(err), "failed to challenge AK certificate: %v", err)
	}

	return &pb.ChallengeAKCertificateResponse{
		ChallengeId:     resp.ChallengeID,
		CredentialBlob:  resp.CredentialBlob,
		EncryptedSecret: resp.EncryptedSecret,
	}, nil
}

// IssueAKCertificate completes Attestation Key certification: the AK
// certificate is issued only when the activated secret answers the
// challenge from ChallengeAKCertificate.
func (s *Service) IssueAKCertificate(ctx context.Context, req *pb.IssueAKCertificateRequest) (*pb.IssueAKCertificateResponse, error) {
	ca := s.ca
	if ca == nil {
		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
	}

	if err := s.authorize(ctx, auth.ResourceCerts, auth.ActionIssue, ""); err != nil {
		return nil, err
	}

	if req.GetChallengeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "challenge id is required")
	}

	// An empty secret goes to the CA, which consumes the challenge and
	// refuses it.

	issuer, ok := ca.(grpcCAMethodIssueAK)
	if !ok {
		return nil, status.Error(codes.Unavailable, "CA does not support TCG operations")
	}

	resp, err := issuer.IssueAKCertificate(ctx, &transport.IssueAKCertificateRequest{
		ChallengeID:     req.GetChallengeId(),
		ActivatedSecret: req.GetActivatedSecret(),
	})
	if err != nil {
		return nil, wrapWriteError(ctx, s.xkmsService, err, akRefusalCode(err), "failed to issue AK certificate: %v", err)
	}

	return &pb.IssueAKCertificateResponse{
		CertificateDer: resp.CertificateDER,
		CertificatePem: resp.CertificatePEM,
		SerialNumber:   resp.SerialNumber,
	}, nil
}

// SignTCGCSR signs a TCG-CSR-IDEVID and returns IAK and IDevID certificates.
func (s *Service) SignTCGCSR(ctx context.Context, req *pb.SignTCGCSRRequest) (*pb.SignTCGCSRResponse, error) {
	ca := s.ca
	if ca == nil {
		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
	}

	if err := s.authorize(ctx, auth.ResourceCerts, auth.ActionIssue, ""); err != nil {
		return nil, err
	}

	if req.GetCommonName() == "" {
		return nil, status.Error(codes.InvalidArgument, "common name is required")
	}

	if len(req.GetTcgCsr()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "TCG CSR data is required")
	}

	signer, ok := ca.(grpcCAMethodSignTCGCSR)
	if !ok {
		return nil, status.Error(codes.Unavailable, "CA does not support TCG operations")
	}

	resp, err := signer.SignTCGCSR(ctx, &transport.SignTCGCSRRequest{
		CommonName:   req.GetCommonName(),
		Organization: req.GetOrganization(),
		TCGCSR:       req.GetTcgCsr(),
	})
	if err != nil {
		return nil, wrapWriteError(ctx, s.xkmsService, err, codes.Internal, "failed to sign TCG CSR: %v", err)
	}

	return &pb.SignTCGCSRResponse{
		IakCertDer:    resp.IAKCertDER,
		IdevidCertDer: resp.IDevIDCertDER,
	}, nil
}

// EnrollDevice performs full TCG device enrollment with credential activation challenge.
func (s *Service) EnrollDevice(ctx context.Context, req *pb.EnrollDeviceRequest) (*pb.EnrollDeviceResponse, error) {
	ca := s.ca
	if ca == nil {
		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
	}

	if err := s.authorize(ctx, auth.ResourceCerts, auth.ActionIssue, ""); err != nil {
		return nil, err
	}

	if req.GetCommonName() == "" {
		return nil, status.Error(codes.InvalidArgument, "common name is required")
	}

	if len(req.GetPackedCsr()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "packed CSR data is required")
	}

	enroller, ok := ca.(grpcCAMethodEnrollDevice)
	if !ok {
		return nil, status.Error(codes.Unavailable, "CA does not support TCG operations")
	}

	resp, err := enroller.EnrollDevice(ctx, &transport.EnrollDeviceRequest{
		CommonName:   req.GetCommonName(),
		Organization: req.GetOrganization(),
		PackedCSR:    req.GetPackedCsr(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to enroll device: %v", err)
	}

	return &pb.EnrollDeviceResponse{
		IakCertDer:      resp.IAKCertDER,
		IdevidCertDer:   resp.IDevIDCertDER,
		CredentialBlob:  resp.CredentialBlob,
		EncryptedSecret: resp.EncryptedSecret,
		PlainSecret:     resp.PlainSecret,
	}, nil
}

// IssueLAKCertificate issues a Local Attestation Key certificate in the
// WebAuthn Level 2 section 8.3.1 profile (go-xkms#715).
func (s *Service) IssueLAKCertificate(ctx context.Context, req *pb.IssueLAKCertificateRequest) (*pb.IssueLAKCertificateResponse, error) {
	ca := s.ca
	if ca == nil {
		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
	}

	if err := s.authorize(ctx, auth.ResourceCerts, auth.ActionIssue, ""); err != nil {
		return nil, err
	}

	if req.GetTpmManufacturer() == "" || req.GetTpmModel() == "" || req.GetTpmFirmwareVersion() == "" {
		return nil, status.Error(codes.InvalidArgument, "TPM manufacturer, model and firmware version are required")
	}

	if len(req.GetIakCertificateDer()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "IAK certificate is required")
	}

	if len(req.GetCertifyInfo()) == 0 || len(req.GetSignature()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "TPM2_Certify evidence (certify info and signature) is required")
	}

	if len(req.GetLakPublicArea()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "LAK public area is required")
	}

	issuer, ok := ca.(grpcCAMethodIssueLAK)
	if !ok {
		return nil, status.Error(codes.Unavailable, "CA does not support TCG operations")
	}

	resp, err := issuer.IssueLAKCertificate(ctx, &transport.IssueLAKCertificateRequest{
		TPMManufacturer:    req.GetTpmManufacturer(),
		TPMModel:           req.GetTpmModel(),
		TPMFirmwareVersion: req.GetTpmFirmwareVersion(),
		IAKCertificateDER:  req.GetIakCertificateDer(),
		CertifyInfo:        req.GetCertifyInfo(),
		Signature:          req.GetSignature(),
		SignatureAlgorithm: int(req.GetSignatureAlgorithm()),
		LAKPublicArea:      req.GetLakPublicArea(),
		Nonce:              req.GetNonce(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to issue LAK certificate: %v", err)
	}

	return &pb.IssueLAKCertificateResponse{
		CertificateDer: resp.CertificateDER,
		CertificatePem: resp.CertificatePEM,
		SerialNumber:   resp.SerialNumber,
	}, nil
}
