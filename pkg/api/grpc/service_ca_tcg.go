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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	xkmsca "github.com/jeremyhahn/go-xkms/pkg/ca"
)

// grpcCAMethodIssueEK issues an Endorsement Key certificate.
// disabledMethods names the KeystoreService RPCs the xkms.v1 contract still
// declares but no listener registers. IssueAKCertificate is disabled by owner
// ruling 2026 (#3013): the standalone AK certificate command issues without
// TPM-residency proof. Leaving the method in the registered descriptor would
// let a listener resolve it and enforce its certs:issue permission before the
// unimplemented stub answers, so a caller would see PermissionDenied (or
// Unavailable during startup) where an absent method answers Unimplemented
// (#3140).
var disabledMethods = map[string]struct{}{
	"IssueAKCertificate": {},
}

// DisabledMethods returns the full method names ("/service/method") of the
// KeystoreService RPCs ServiceDesc leaves out.
func DisabledMethods() []string {
	out := make([]string, 0, len(disabledMethods))
	for _, md := range pb.KeystoreService_ServiceDesc.Methods {
		if _, off := disabledMethods[md.MethodName]; off {
			out = append(out, "/"+pb.KeystoreService_ServiceDesc.ServiceName+"/"+md.MethodName)
		}
	}
	return out
}

// ServiceDesc returns a copy of the generated KeystoreService descriptor
// without the disabled methods. Every listener registers this descriptor, never
// pb.KeystoreService_ServiceDesc, so a disabled RPC is answered Unimplemented
// on the wire exactly as an unknown one is.
func ServiceDesc() *grpc.ServiceDesc {
	src := &pb.KeystoreService_ServiceDesc
	desc := *src
	desc.Methods = make([]grpc.MethodDesc, 0, len(src.Methods))
	for _, md := range src.Methods {
		if _, off := disabledMethods[md.MethodName]; off {
			continue
		}
		desc.Methods = append(desc.Methods, md)
	}
	desc.Streams = append([]grpc.StreamDesc(nil), src.Streams...)
	return &desc
}

// RegisterService registers srv on reg under ServiceDesc.
func RegisterService(reg grpc.ServiceRegistrar, srv pb.KeystoreServiceServer) {
	reg.RegisterService(ServiceDesc(), srv)
}

type grpcCAMethodIssueEK interface {
	IssueEKCertificate(ctx context.Context, req *transport.IssueEKCertificateRequest) (*transport.IssueEKCertificateResponse, error)
}

// Disabled by owner ruling 2026: the standalone AK certificate command issues without TPM-residency proof (#3013).
// // grpcCAMethodIssueAK issues an Attestation Key certificate.
// type grpcCAMethodIssueAK interface {
//	IssueAKCertificate(ctx context.Context, req *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error)
// }

// grpcCAMethodSignTCGCSR signs a TCG-CSR-IDEVID.
type grpcCAMethodSignTCGCSR interface {
	SignTCGCSR(ctx context.Context, req *transport.SignTCGCSRRequest) (*transport.SignTCGCSRResponse, error)
}

// grpcCAMethodEnrollDevice performs full TCG device enrollment.
type grpcCAMethodEnrollDevice interface {
	EnrollDevice(ctx context.Context, req *transport.EnrollDeviceRequest) (*transport.EnrollDeviceResponse, error)
}

type grpcCAMethodCompleteDeviceEnrollment interface {
	CompleteDeviceEnrollment(ctx context.Context, req *transport.CompleteDeviceEnrollmentRequest) (*transport.CompleteDeviceEnrollmentResponse, error)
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

	if err := s.authorizePermission(ctx, qrdbsdk.PermissionCertsIssue, ""); err != nil {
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

// Disabled by owner ruling 2026: the standalone AK certificate command issues without TPM-residency proof (#3013).
// // IssueAKCertificate issues an Attestation Key certificate for a TPM.
// func (s *Service) IssueAKCertificate(ctx context.Context, req *pb.IssueAKCertificateRequest) (*pb.IssueAKCertificateResponse, error) {
//	ca := s.ca
//	if ca == nil {
//		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
//	}
//
//	if err := s.authorizePermission(ctx, qrdbsdk.PermissionCertsIssue, ""); err != nil {
//		return nil, err
//	}
//
//	if req.GetCommonName() == "" {
//		return nil, status.Error(codes.InvalidArgument, "common name is required")
//	}
//
//	if len(req.GetPublicKey()) == 0 {
//		return nil, status.Error(codes.InvalidArgument, "public key is required")
//	}
//
//	issuer, ok := ca.(grpcCAMethodIssueAK)
//	if !ok {
//		return nil, status.Error(codes.Unavailable, "CA does not support TCG operations")
//	}
//
//	resp, err := issuer.IssueAKCertificate(ctx, &transport.IssueAKCertificateRequest{
//		CommonName:   req.GetCommonName(),
//		Organization: req.GetOrganization(),
//		PublicKey:    req.GetPublicKey(),
//	})
//	if err != nil {
//		code := codes.Internal
//		// An AK certificate needs TPM residency proof (go-xkms#2859).
//		if errors.Is(err, xkmsca.ErrTCGAKResidencyRequired) {
//			code = codes.PermissionDenied
//		}
//		return nil, status.Errorf(code, "failed to issue AK certificate: %v", err)
//	}
//
//	return &pb.IssueAKCertificateResponse{
//		CertificateDer: resp.CertificateDER,
//		CertificatePem: resp.CertificatePEM,
//		SerialNumber:   resp.SerialNumber,
//	}, nil
// }

// SignTCGCSR signs a TCG-CSR-IDEVID and returns IAK and IDevID certificates.
func (s *Service) SignTCGCSR(ctx context.Context, req *pb.SignTCGCSRRequest) (*pb.SignTCGCSRResponse, error) {
	ca := s.ca
	if ca == nil {
		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
	}

	if err := s.authorizePermission(ctx, qrdbsdk.PermissionCertsIssue, ""); err != nil {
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

	if err := s.authorizePermission(ctx, qrdbsdk.PermissionCertsIssue, ""); err != nil {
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
		EnrollmentId:    resp.EnrollmentID,
		CredentialBlob:  resp.CredentialBlob,
		EncryptedSecret: resp.EncryptedSecret,
	}, nil
}

// CompleteDeviceEnrollment finishes a pending TCG enrollment. The CA
// compares the activated secret with the one sealed by EnrollDevice and
// only then issues the IAK and IDevID certificates.
func (s *Service) CompleteDeviceEnrollment(ctx context.Context, req *pb.CompleteDeviceEnrollmentRequest) (*pb.CompleteDeviceEnrollmentResponse, error) {
	ca := s.ca
	if ca == nil {
		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
	}

	if err := s.authorizePermission(ctx, qrdbsdk.PermissionCertsIssue, ""); err != nil {
		return nil, err
	}

	if req.GetEnrollmentId() == "" {
		return nil, status.Error(codes.InvalidArgument, "enrollment id is required")
	}

	if len(req.GetActivatedSecret()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "activated secret is required")
	}

	completer, ok := ca.(grpcCAMethodCompleteDeviceEnrollment)
	if !ok {
		return nil, status.Error(codes.Unavailable, "CA does not support TCG operations")
	}

	resp, err := completer.CompleteDeviceEnrollment(ctx, &transport.CompleteDeviceEnrollmentRequest{
		EnrollmentID:    req.GetEnrollmentId(),
		ActivatedSecret: req.GetActivatedSecret(),
	})
	if err != nil {
		return nil, status.Errorf(completeEnrollmentCode(err), "failed to complete device enrollment: %v", err)
	}

	return &pb.CompleteDeviceEnrollmentResponse{
		IakCertDer:    resp.IAKCertDER,
		IdevidCertDer: resp.IDevIDCertDER,
	}, nil
}

// completeEnrollmentCode maps the enrollment sentinels to gRPC codes.
func completeEnrollmentCode(err error) codes.Code {
	switch {
	case errors.Is(err, xkmsca.ErrTCGActivationSecretMismatch):
		return codes.PermissionDenied
	case errors.Is(err, xkmsca.ErrTCGEnrollmentNotFound),
		errors.Is(err, xkmsca.ErrTCGEnrollmentExpired):
		return codes.NotFound
	case errors.Is(err, xkmsca.ErrTCGActivationSecretRequired):
		return codes.InvalidArgument
	default:
		return codes.Internal
	}
}

// IssueLAKCertificate issues a Local Attestation Key certificate in the
// WebAuthn Level 2 section 8.3.1 profile (go-xkms#715).
func (s *Service) IssueLAKCertificate(ctx context.Context, req *pb.IssueLAKCertificateRequest) (*pb.IssueLAKCertificateResponse, error) {
	ca := s.ca
	if ca == nil {
		return nil, status.Error(codes.Unavailable, ErrCANotConfigured.Error())
	}

	if err := s.authorizePermission(ctx, qrdbsdk.PermissionCertsIssue, ""); err != nil {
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
