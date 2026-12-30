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

package unix

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

// signRecordingServer keeps the last sign request that reached the server.
type signRecordingServer struct {
	mockKeystoreServer
	got *pb.SignRequest
}

func (s *signRecordingServer) Sign(ctx context.Context, req *pb.SignRequest) (*pb.SignResponse, error) {
	s.got = req
	resp, err := s.mockKeystoreServer.Sign(ctx, req)
	if resp != nil {
		resp.Hash = "SHA-384"
	}
	return resp, err
}

// TestSign_CarriesTheCheckedVersionAndScheme checks finding #3468: the
// client sends SignRequest.KeyVersion and SignatureAlgorithm on the wire, so
// the service can refuse a version or scheme the caller did not check before
// it signs. Dropping them would let a rotation sign with an unchecked version.
func TestSign_CarriesTheCheckedVersionAndScheme(t *testing.T) {
	lis := bufconn.Listen(bufSize)
	rec := &signRecordingServer{}
	srv := grpc.NewServer()
	pb.RegisterKeystoreServiceServer(srv, rec)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	tr := &Transport{config: transport.DefaultConfig(), conn: conn, client: pb.NewKeystoreServiceClient(conn), connected: true}

	signed, err := tr.Sign(context.Background(), &transport.SignRequest{
		KeyID: "key-1", Backend: "software", Data: []byte("d"), KeyVersion: 2, SignatureAlgorithm: "ECDSA-SHA256",
	})
	require.NoError(t, err)
	require.NotNil(t, rec.got)
	assert.Equal(t, uint32(2), rec.got.GetKeyVersion())
	assert.Equal(t, "ECDSA-SHA256", rec.got.GetSignatureAlgorithm())
	// The hash the service signed over comes back, so the caller can
	// verify a signature whose hash the policy chose.
	assert.Equal(t, "SHA-384", signed.Hash)
}
