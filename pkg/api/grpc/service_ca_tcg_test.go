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
	"fmt"
	"testing"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	xkmsca "github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// mockCAIssueEK implements grpcCAMethodIssueEK.
type mockCAIssueEK struct {
	resp *transport.IssueEKCertificateResponse
	err  error
}

func (m *mockCAIssueEK) IssueEKCertificate(_ context.Context, _ *transport.IssueEKCertificateRequest) (*transport.IssueEKCertificateResponse, error) {
	return m.resp, m.err
}

// mockCAIssueAK implements grpcCAMethodIssueAK.
type mockCAIssueAK struct {
	resp *transport.IssueAKCertificateResponse
	err  error
}

func (m *mockCAIssueAK) IssueAKCertificate(_ context.Context, _ *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error) {
	return m.resp, m.err
}

// mockCASignTCGCSR implements grpcCAMethodSignTCGCSR.
type mockCASignTCGCSR struct {
	resp *transport.SignTCGCSRResponse
	err  error
}

func (m *mockCASignTCGCSR) SignTCGCSR(_ context.Context, _ *transport.SignTCGCSRRequest) (*transport.SignTCGCSRResponse, error) {
	return m.resp, m.err
}

// mockCAEnrollDevice implements grpcCAMethodEnrollDevice.
type mockCAEnrollDevice struct {
	resp *transport.EnrollDeviceResponse
	err  error
}

func (m *mockCAEnrollDevice) EnrollDevice(_ context.Context, _ *transport.EnrollDeviceRequest) (*transport.EnrollDeviceResponse, error) {
	return m.resp, m.err
}

// mockCAIssueLAK implements grpcCAMethodIssueLAK.
type mockCAIssueLAK struct {
	resp *transport.IssueLAKCertificateResponse
	err  error
}

func (m *mockCAIssueLAK) IssueLAKCertificate(_ context.Context, _ *transport.IssueLAKCertificateRequest) (*transport.IssueLAKCertificateResponse, error) {
	return m.resp, m.err
}

func TestIssueEKCertificate(t *testing.T) {
	svc := NewService(nil, nil, nil)

	t.Run("returns error when CA not configured", func(t *testing.T) {
		svc.SetCA(nil)

		_, err := svc.IssueEKCertificate(context.Background(), &pb.IssueEKCertificateRequest{
			CommonName:  "test",
			EkPublicKey: []byte("key"),
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unavailable, st.Code())
	})

	t.Run("returns error when common name is empty", func(t *testing.T) {
		svc.SetCA(&mockCAIssueEK{})

		_, err := svc.IssueEKCertificate(context.Background(), &pb.IssueEKCertificateRequest{
			CommonName:  "",
			EkPublicKey: []byte("key"),
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("returns error when EK public key is empty", func(t *testing.T) {
		svc.SetCA(&mockCAIssueEK{})

		_, err := svc.IssueEKCertificate(context.Background(), &pb.IssueEKCertificateRequest{
			CommonName: "test",
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("returns error when CA does not support TCG", func(t *testing.T) {
		svc.SetCA("not-tcg-ca")

		_, err := svc.IssueEKCertificate(context.Background(), &pb.IssueEKCertificateRequest{
			CommonName:  "test",
			EkPublicKey: []byte("key"),
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unavailable, st.Code())
	})

	t.Run("returns error when issuance fails", func(t *testing.T) {
		svc.SetCA(&mockCAIssueEK{err: errors.New("ek issue failed")})

		_, err := svc.IssueEKCertificate(context.Background(), &pb.IssueEKCertificateRequest{
			CommonName:  "test",
			EkPublicKey: []byte("key"),
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Internal, st.Code())
	})

	t.Run("returns certificate on success", func(t *testing.T) {
		svc.SetCA(&mockCAIssueEK{resp: &transport.IssueEKCertificateResponse{
			CertificateDER: []byte("der"),
			CertificatePEM: []byte("pem"),
			SerialNumber:   "abc123",
		}})

		resp, err := svc.IssueEKCertificate(context.Background(), &pb.IssueEKCertificateRequest{
			CommonName:   "test",
			Organization: "org",
			EkPublicKey:  []byte("key"),
		})
		require.NoError(t, err)
		assert.Equal(t, []byte("der"), resp.CertificateDer)
		assert.Equal(t, []byte("pem"), resp.CertificatePem)
		assert.Equal(t, "abc123", resp.SerialNumber)
	})
}

// TestIssueAKCertificate pins owner ruling 2026 (#3013): Service no longer
// implements IssueAKCertificate, so the embedded
// pb.UnimplementedKeystoreServiceServer answers codes.Unimplemented, whatever
// the CA wiring and request. The xkms.proto wire contract is unchanged.
func TestIssueAKCertificate(t *testing.T) {
	svc := NewService(nil, nil, nil)

	t.Run("answers Unimplemented when CA not configured", func(t *testing.T) {
		svc.SetCA(nil)

		resp, err := svc.IssueAKCertificate(context.Background(), &pb.IssueAKCertificateRequest{
			CommonName: "test",
			PublicKey:  []byte("key"),
		})
		require.Error(t, err)
		assert.Nil(t, resp)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unimplemented, st.Code())
	})

	t.Run("answers Unimplemented when common name is empty", func(t *testing.T) {
		svc.SetCA(&mockCAIssueAK{})

		resp, err := svc.IssueAKCertificate(context.Background(), &pb.IssueAKCertificateRequest{
			PublicKey: []byte("key"),
		})
		require.Error(t, err)
		assert.Nil(t, resp)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unimplemented, st.Code())
	})

	t.Run("answers Unimplemented when public key is empty", func(t *testing.T) {
		svc.SetCA(&mockCAIssueAK{})

		resp, err := svc.IssueAKCertificate(context.Background(), &pb.IssueAKCertificateRequest{
			CommonName: "test",
		})
		require.Error(t, err)
		assert.Nil(t, resp)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unimplemented, st.Code())
	})

	t.Run("answers Unimplemented when CA does not support TCG", func(t *testing.T) {
		svc.SetCA("not-tcg-ca")

		resp, err := svc.IssueAKCertificate(context.Background(), &pb.IssueAKCertificateRequest{
			CommonName: "test",
			PublicKey:  []byte("key"),
		})
		require.Error(t, err)
		assert.Nil(t, resp)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unimplemented, st.Code())
	})

	t.Run("answers Unimplemented when issuance would fail", func(t *testing.T) {
		svc.SetCA(&mockCAIssueAK{err: errors.New("ak issue failed")})

		resp, err := svc.IssueAKCertificate(context.Background(), &pb.IssueAKCertificateRequest{
			CommonName: "test",
			PublicKey:  []byte("key"),
		})
		require.Error(t, err)
		assert.Nil(t, resp)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unimplemented, st.Code())
	})

	t.Run("answers Unimplemented when issuance would succeed", func(t *testing.T) {
		svc.SetCA(&mockCAIssueAK{resp: &transport.IssueAKCertificateResponse{
			CertificateDER: []byte("der"),
			CertificatePEM: []byte("pem"),
			SerialNumber:   "def456",
		}})

		resp, err := svc.IssueAKCertificate(context.Background(), &pb.IssueAKCertificateRequest{
			CommonName:   "test",
			Organization: "org",
			PublicKey:    []byte("key"),
		})
		require.Error(t, err)
		assert.Nil(t, resp)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unimplemented, st.Code())
	})
}

func TestSignTCGCSR(t *testing.T) {
	svc := NewService(nil, nil, nil)

	t.Run("returns error when CA not configured", func(t *testing.T) {
		svc.SetCA(nil)

		_, err := svc.SignTCGCSR(context.Background(), &pb.SignTCGCSRRequest{
			CommonName: "test",
			TcgCsr:     []byte("csr"),
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unavailable, st.Code())
	})

	t.Run("returns error when common name is empty", func(t *testing.T) {
		svc.SetCA(&mockCASignTCGCSR{})

		_, err := svc.SignTCGCSR(context.Background(), &pb.SignTCGCSRRequest{TcgCsr: []byte("csr")})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("returns error when TCG CSR is empty", func(t *testing.T) {
		svc.SetCA(&mockCASignTCGCSR{})

		_, err := svc.SignTCGCSR(context.Background(), &pb.SignTCGCSRRequest{CommonName: "test"})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("returns error when CA does not support TCG", func(t *testing.T) {
		svc.SetCA("not-tcg-ca")

		_, err := svc.SignTCGCSR(context.Background(), &pb.SignTCGCSRRequest{
			CommonName: "test",
			TcgCsr:     []byte("csr"),
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unavailable, st.Code())
	})

	t.Run("returns error when signing fails", func(t *testing.T) {
		svc.SetCA(&mockCASignTCGCSR{err: errors.New("sign failed")})

		_, err := svc.SignTCGCSR(context.Background(), &pb.SignTCGCSRRequest{
			CommonName: "test",
			TcgCsr:     []byte("csr"),
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Internal, st.Code())
	})

	t.Run("returns certificates on success", func(t *testing.T) {
		svc.SetCA(&mockCASignTCGCSR{resp: &transport.SignTCGCSRResponse{
			IAKCertDER:    []byte("iak-der"),
			IDevIDCertDER: []byte("idevid-der"),
		}})

		resp, err := svc.SignTCGCSR(context.Background(), &pb.SignTCGCSRRequest{
			CommonName:   "test",
			Organization: "org",
			TcgCsr:       []byte("csr"),
		})
		require.NoError(t, err)
		assert.Equal(t, []byte("iak-der"), resp.IakCertDer)
		assert.Equal(t, []byte("idevid-der"), resp.IdevidCertDer)
	})
}

func TestEnrollDevice(t *testing.T) {
	svc := NewService(nil, nil, nil)

	t.Run("returns error when CA not configured", func(t *testing.T) {
		svc.SetCA(nil)

		_, err := svc.EnrollDevice(context.Background(), &pb.EnrollDeviceRequest{
			CommonName: "test",
			PackedCsr:  []byte("csr"),
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unavailable, st.Code())
	})

	t.Run("returns error when common name is empty", func(t *testing.T) {
		svc.SetCA(&mockCAEnrollDevice{})

		_, err := svc.EnrollDevice(context.Background(), &pb.EnrollDeviceRequest{PackedCsr: []byte("csr")})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("returns error when packed CSR is empty", func(t *testing.T) {
		svc.SetCA(&mockCAEnrollDevice{})

		_, err := svc.EnrollDevice(context.Background(), &pb.EnrollDeviceRequest{CommonName: "test"})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("returns error when CA does not support TCG", func(t *testing.T) {
		svc.SetCA("not-tcg-ca")

		_, err := svc.EnrollDevice(context.Background(), &pb.EnrollDeviceRequest{
			CommonName: "test",
			PackedCsr:  []byte("csr"),
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unavailable, st.Code())
	})

	t.Run("returns error when enrollment fails", func(t *testing.T) {
		svc.SetCA(&mockCAEnrollDevice{err: errors.New("enroll failed")})

		_, err := svc.EnrollDevice(context.Background(), &pb.EnrollDeviceRequest{
			CommonName: "test",
			PackedCsr:  []byte("csr"),
		})
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Internal, st.Code())
	})

	t.Run("returns enrollment response on success", func(t *testing.T) {
		svc.SetCA(&mockCAEnrollDevice{resp: &transport.EnrollDeviceResponse{
			EnrollmentID:    "enrollment-1",
			CredentialBlob:  []byte("cred-blob"),
			EncryptedSecret: []byte("enc-secret"),
		}})

		resp, err := svc.EnrollDevice(context.Background(), &pb.EnrollDeviceRequest{
			CommonName:   "test",
			Organization: "org",
			PackedCsr:    []byte("csr"),
		})
		require.NoError(t, err)
		assert.Equal(t, "enrollment-1", resp.EnrollmentId)
		assert.Equal(t, []byte("cred-blob"), resp.CredentialBlob)
		assert.Equal(t, []byte("enc-secret"), resp.EncryptedSecret)
	})
}

// TestCARPCs_NoCallerIdentityIsUnauthenticated proves the CA servicer's
// refusal of a call with no caller identity reaches the wire as
// Unauthenticated on CSR signing, TCG issuance and device enrollment.
func TestCARPCs_NoCallerIdentityIsUnauthenticated(t *testing.T) {
	refused := fmt.Errorf("sign csr: %w", auth.ErrUnauthenticated)
	ctx := context.Background()
	tests := map[string]func() error{
		"sign csr": func() error {
			svc := NewService(nil, nil, nil)
			svc.SetCA(&mockCASignCSR{err: refused})
			_, err := svc.SignCSR(ctx, &pb.SignCSRRequest{CsrPem: []byte("csr")})
			return err
		},
		"sign tcg csr": func() error {
			svc := NewService(nil, nil, nil)
			svc.SetCA(&mockCASignTCGCSR{err: refused})
			_, err := svc.SignTCGCSR(ctx, &pb.SignTCGCSRRequest{CommonName: "device", TcgCsr: []byte("csr")})
			return err
		},
		"enroll device": func() error {
			svc := NewService(nil, nil, nil)
			svc.SetCA(&mockCAEnrollDevice{err: refused})
			_, err := svc.EnrollDevice(ctx, &pb.EnrollDeviceRequest{CommonName: "device", PackedCsr: []byte("csr")})
			return err
		},
		"complete device enrollment": func() error {
			svc := NewService(nil, nil, nil)
			svc.SetCA(&mockCACompleteEnrollment{err: refused})
			_, err := svc.CompleteDeviceEnrollment(ctx, &pb.CompleteDeviceEnrollmentRequest{EnrollmentId: "id-1", ActivatedSecret: []byte("secret")})
			return err
		},
	}
	for name, call := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, codes.Unauthenticated, status.Code(call()))
		})
	}
}

// mockCACompleteEnrollment implements grpcCAMethodCompleteDeviceEnrollment.
type mockCACompleteEnrollment struct {
	resp *transport.CompleteDeviceEnrollmentResponse
	err  error
}

func (m *mockCACompleteEnrollment) CompleteDeviceEnrollment(_ context.Context, _ *transport.CompleteDeviceEnrollmentRequest) (*transport.CompleteDeviceEnrollmentResponse, error) {
	return m.resp, m.err
}

func TestService_CompleteDeviceEnrollment(t *testing.T) {
	svc := NewService(nil, nil, nil)
	valid := &pb.CompleteDeviceEnrollmentRequest{EnrollmentId: "id-1", ActivatedSecret: []byte("secret")}

	codeOf := func(t *testing.T, err error) codes.Code {
		t.Helper()
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		return st.Code()
	}

	t.Run("missing enrollment id", func(t *testing.T) {
		svc.SetCA(&mockCACompleteEnrollment{})
		_, err := svc.CompleteDeviceEnrollment(context.Background(), &pb.CompleteDeviceEnrollmentRequest{ActivatedSecret: []byte("s")})
		assert.Equal(t, codes.InvalidArgument, codeOf(t, err))
	})

	t.Run("missing activated secret", func(t *testing.T) {
		svc.SetCA(&mockCACompleteEnrollment{})
		_, err := svc.CompleteDeviceEnrollment(context.Background(), &pb.CompleteDeviceEnrollmentRequest{EnrollmentId: "id-1"})
		assert.Equal(t, codes.InvalidArgument, codeOf(t, err))
	})

	t.Run("CA without TCG support", func(t *testing.T) {
		svc.SetCA("not-tcg-ca")
		_, err := svc.CompleteDeviceEnrollment(context.Background(), valid)
		assert.Equal(t, codes.Unavailable, codeOf(t, err))
	})

	for name, tc := range map[string]struct {
		err  error
		want codes.Code
	}{
		"wrong secret": {xkmsca.ErrTCGActivationSecretMismatch, codes.PermissionDenied},
		"unknown id":   {xkmsca.ErrTCGEnrollmentNotFound, codes.NotFound},
		"expired":      {xkmsca.ErrTCGEnrollmentExpired, codes.NotFound},
		"no secret":    {xkmsca.ErrTCGActivationSecretRequired, codes.InvalidArgument},
		"other":        {errors.New("boom"), codes.Internal},
	} {
		t.Run(name, func(t *testing.T) {
			svc.SetCA(&mockCACompleteEnrollment{err: fmt.Errorf("complete: %w", tc.err)})
			_, err := svc.CompleteDeviceEnrollment(context.Background(), valid)
			assert.Equal(t, tc.want, codeOf(t, err))
		})
	}

	t.Run("returns both certificates", func(t *testing.T) {
		svc.SetCA(&mockCACompleteEnrollment{resp: &transport.CompleteDeviceEnrollmentResponse{
			IAKCertDER:    []byte("iak-der"),
			IDevIDCertDER: []byte("idevid-der"),
		}})
		resp, err := svc.CompleteDeviceEnrollment(context.Background(), valid)
		require.NoError(t, err)
		assert.Equal(t, []byte("iak-der"), resp.IakCertDer)
		assert.Equal(t, []byte("idevid-der"), resp.IdevidCertDer)
	})
}

func TestIssueLAKCertificate(t *testing.T) {
	svc := NewService(nil, nil, nil)

	validReq := func() *pb.IssueLAKCertificateRequest {
		return &pb.IssueLAKCertificateRequest{
			TpmManufacturer:    "IBM",
			TpmModel:           "SW TPM",
			TpmFirmwareVersion: "1.2.3",
			IakCertificateDer:  []byte("iak-cert"),
			CertifyInfo:        []byte("certify-info"),
			Signature:          []byte("signature"),
			LakPublicArea:      []byte("lak-pub"),
		}
	}

	t.Run("returns error when CA not configured", func(t *testing.T) {
		svc.SetCA(nil)

		_, err := svc.IssueLAKCertificate(context.Background(), validReq())
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unavailable, st.Code())
	})

	t.Run("returns error when TPM device info is missing", func(t *testing.T) {
		svc.SetCA(&mockCAIssueLAK{})

		req := validReq()
		req.TpmManufacturer = ""
		_, err := svc.IssueLAKCertificate(context.Background(), req)
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("returns error when IAK certificate is missing", func(t *testing.T) {
		svc.SetCA(&mockCAIssueLAK{})

		req := validReq()
		req.IakCertificateDer = nil
		_, err := svc.IssueLAKCertificate(context.Background(), req)
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("returns error when certify evidence is missing", func(t *testing.T) {
		svc.SetCA(&mockCAIssueLAK{})

		req := validReq()
		req.CertifyInfo = nil
		_, err := svc.IssueLAKCertificate(context.Background(), req)
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("returns error when LAK public area is missing", func(t *testing.T) {
		svc.SetCA(&mockCAIssueLAK{})

		req := validReq()
		req.LakPublicArea = nil
		_, err := svc.IssueLAKCertificate(context.Background(), req)
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.InvalidArgument, st.Code())
	})

	t.Run("returns error when CA does not support TCG", func(t *testing.T) {
		svc.SetCA("not-tcg-ca")

		_, err := svc.IssueLAKCertificate(context.Background(), validReq())
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unavailable, st.Code())
	})

	t.Run("returns error when issuance fails", func(t *testing.T) {
		svc.SetCA(&mockCAIssueLAK{err: errors.New("lak issue failed")})

		_, err := svc.IssueLAKCertificate(context.Background(), validReq())
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Internal, st.Code())
	})

	t.Run("returns certificate on success", func(t *testing.T) {
		svc.SetCA(&mockCAIssueLAK{resp: &transport.IssueLAKCertificateResponse{
			CertificateDER: []byte("der"),
			CertificatePEM: []byte("pem"),
			SerialNumber:   "lak123",
		}})

		resp, err := svc.IssueLAKCertificate(context.Background(), validReq())
		require.NoError(t, err)
		assert.Equal(t, []byte("der"), resp.CertificateDer)
		assert.Equal(t, []byte("pem"), resp.CertificatePem)
		assert.Equal(t, "lak123", resp.SerialNumber)
	})
}
