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
	"testing"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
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

// mockCAChallengeAK implements grpcCAMethodChallengeAK.
type mockCAChallengeAK struct {
	resp *transport.ChallengeAKCertificateResponse
	err  error
	got  *transport.ChallengeAKCertificateRequest
}

func (m *mockCAChallengeAK) ChallengeAKCertificate(_ context.Context, req *transport.ChallengeAKCertificateRequest) (*transport.ChallengeAKCertificateResponse, error) {
	m.got = req
	return m.resp, m.err
}

func TestChallengeAKCertificate(t *testing.T) {
	svc := NewService(nil, nil, nil)
	valid := func() *pb.ChallengeAKCertificateRequest {
		return &pb.ChallengeAKCertificateRequest{
			CommonName:    "test",
			AkPublicArea:  []byte("area"),
			EkCertificate: []byte("ek"),
		}
	}
	code := func(t *testing.T, err error) codes.Code {
		t.Helper()
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		return st.Code()
	}

	t.Run("returns error when CA not configured", func(t *testing.T) {
		svc.SetCA(nil)
		_, err := svc.ChallengeAKCertificate(context.Background(), valid())
		assert.Equal(t, codes.Unavailable, code(t, err))
	})

	t.Run("refuses a request without evidence", func(t *testing.T) {
		svc.SetCA(&mockCAChallengeAK{})
		for name, mutate := range map[string]func(*pb.ChallengeAKCertificateRequest){
			"no common name": func(r *pb.ChallengeAKCertificateRequest) { r.CommonName = "" },
			"no public area": func(r *pb.ChallengeAKCertificateRequest) { r.AkPublicArea = nil },
			"no ek":          func(r *pb.ChallengeAKCertificateRequest) { r.EkCertificate = nil },
		} {
			req := valid()
			mutate(req)
			_, err := svc.ChallengeAKCertificate(context.Background(), req)
			assert.Equal(t, codes.InvalidArgument, code(t, err), name)
		}
	})

	t.Run("returns error when CA does not support TCG", func(t *testing.T) {
		svc.SetCA("not-tcg-ca")
		_, err := svc.ChallengeAKCertificate(context.Background(), valid())
		assert.Equal(t, codes.Unavailable, code(t, err))
	})

	t.Run("returns error when the CA refuses the evidence", func(t *testing.T) {
		svc.SetCA(&mockCAChallengeAK{err: errors.New("software key")})
		_, err := svc.ChallengeAKCertificate(context.Background(), valid())
		assert.Equal(t, codes.Internal, code(t, err))
	})

	t.Run("returns the challenge on success", func(t *testing.T) {
		m := &mockCAChallengeAK{resp: &transport.ChallengeAKCertificateResponse{
			ChallengeID:     "id",
			CredentialBlob:  []byte("blob"),
			EncryptedSecret: []byte("enc"),
		}}
		svc.SetCA(m)
		resp, err := svc.ChallengeAKCertificate(context.Background(), valid())
		require.NoError(t, err)
		assert.Equal(t, "id", resp.ChallengeId)
		assert.Equal(t, []byte("blob"), resp.CredentialBlob)
		assert.Equal(t, []byte("enc"), resp.EncryptedSecret)
		assert.Equal(t, []byte("area"), m.got.AKPublicArea)
		assert.Equal(t, []byte("ek"), m.got.EKCertificate)
	})
}

func TestIssueAKCertificate(t *testing.T) {
	svc := NewService(nil, nil, nil)
	valid := func() *pb.IssueAKCertificateRequest {
		return &pb.IssueAKCertificateRequest{ChallengeId: "id", ActivatedSecret: []byte("secret")}
	}
	code := func(t *testing.T, err error) codes.Code {
		t.Helper()
		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		return st.Code()
	}

	t.Run("returns error when CA not configured", func(t *testing.T) {
		svc.SetCA(nil)
		_, err := svc.IssueAKCertificate(context.Background(), valid())
		assert.Equal(t, codes.Unavailable, code(t, err))
	})

	t.Run("refuses a bare request without a challenge answer", func(t *testing.T) {
		svc.SetCA(&mockCAIssueAK{})
		_, err := svc.IssueAKCertificate(context.Background(), &pb.IssueAKCertificateRequest{ActivatedSecret: []byte("s")})
		assert.Equal(t, codes.InvalidArgument, code(t, err))
		_, err = svc.IssueAKCertificate(context.Background(), &pb.IssueAKCertificateRequest{ChallengeId: "id"})
		assert.Equal(t, codes.InvalidArgument, code(t, err))
	})

	t.Run("returns error when CA does not support TCG", func(t *testing.T) {
		svc.SetCA("not-tcg-ca")
		_, err := svc.IssueAKCertificate(context.Background(), valid())
		assert.Equal(t, codes.Unavailable, code(t, err))
	})

	t.Run("returns error when activation fails", func(t *testing.T) {
		svc.SetCA(&mockCAIssueAK{err: errors.New("wrong secret")})
		_, err := svc.IssueAKCertificate(context.Background(), valid())
		assert.Equal(t, codes.Internal, code(t, err))
	})

	t.Run("returns certificate on success", func(t *testing.T) {
		svc.SetCA(&mockCAIssueAK{resp: &transport.IssueAKCertificateResponse{
			CertificateDER: []byte("der"),
			CertificatePEM: []byte("pem"),
			SerialNumber:   "def456",
		}})
		resp, err := svc.IssueAKCertificate(context.Background(), valid())
		require.NoError(t, err)
		assert.Equal(t, []byte("der"), resp.CertificateDer)
		assert.Equal(t, []byte("pem"), resp.CertificatePem)
		assert.Equal(t, "def456", resp.SerialNumber)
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
			IAKCertDER:      []byte("iak-der"),
			IDevIDCertDER:   []byte("idevid-der"),
			CredentialBlob:  []byte("cred-blob"),
			EncryptedSecret: []byte("enc-secret"),
			PlainSecret:     []byte("plain-secret"),
		}})

		resp, err := svc.EnrollDevice(context.Background(), &pb.EnrollDeviceRequest{
			CommonName:   "test",
			Organization: "org",
			PackedCsr:    []byte("csr"),
		})
		require.NoError(t, err)
		assert.Equal(t, []byte("iak-der"), resp.IakCertDer)
		assert.Equal(t, []byte("idevid-der"), resp.IdevidCertDer)
		assert.Equal(t, []byte("cred-blob"), resp.CredentialBlob)
		assert.Equal(t, []byte("enc-secret"), resp.EncryptedSecret)
		assert.Equal(t, []byte("plain-secret"), resp.PlainSecret)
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
