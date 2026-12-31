// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package unix

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// offlineRootKeystoreServer answers OfflineSigningRequests with one waiting
// child and no awaiting list, and ImportIssuedCA with the CA it completed,
// recording the certificate; with refuse set the import is refused with
// InvalidArgument as the server refuses a certificate the root did not sign.
type offlineRootKeystoreServer struct {
	pb.UnimplementedKeystoreServiceServer
	refuse   bool
	imported []byte
}

func (s *offlineRootKeystoreServer) OfflineSigningRequests(_ context.Context, _ *pb.OfflineSigningRequestsRequest) (*pb.OfflineSigningRequestsResponse, error) {
	return &pb.OfflineSigningRequestsResponse{
		Requests: []*pb.OfflineSigningRequest{{CommonName: "Issuing CA", CsrPem: []byte("csr")}},
	}, nil
}

func (s *offlineRootKeystoreServer) ImportIssuedCA(_ context.Context, req *pb.ImportIssuedCARequest) (*pb.ImportIssuedCAResponse, error) {
	if s.refuse {
		return nil, status.Error(codes.InvalidArgument, "issued CA certificate refused: wrong issuer")
	}
	s.imported = req.GetCertificatePem()
	return &pb.ImportIssuedCAResponse{CommonName: "Issuing CA", Awaiting: []string{"Other CA"}}, nil
}

// TestOfflineRoot_Parity proves the Unix client reads every field of the
// server's offline root responses, an absent awaiting list as an empty one,
// sends the certificate, refuses a nil import request, and returns the
// server's refusal and Unimplemented as errors.
func TestOfflineRoot_Parity(t *testing.T) {
	srv := &offlineRootKeystoreServer{}
	tr := newDeviceBufconnTransport(t, srv)
	ctx := context.Background()

	list, err := tr.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
	require.NoError(t, err)
	assert.Equal(t, []transport.OfflineSigningRequest{{CommonName: "Issuing CA", CSRPEM: []byte("csr")}}, list.Requests)
	assert.Equal(t, []string{}, list.Awaiting)

	imp, err := tr.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.NoError(t, err)
	assert.Equal(t, "Issuing CA", imp.CommonName)
	assert.Equal(t, []string{"Other CA"}, imp.Awaiting)
	assert.Equal(t, []byte("cert"), srv.imported)

	_, err = tr.ImportIssuedCA(ctx, nil)
	require.ErrorIs(t, err, transport.ErrInvalidRequest)

	srv.refuse = true
	_, err = tr.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	plain := newDeviceBufconnTransport(t, &pb.UnimplementedKeystoreServiceServer{})
	_, err = plain.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	_, err = plain.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}
