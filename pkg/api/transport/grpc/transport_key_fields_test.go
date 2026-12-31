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

package grpc

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	grpclib "google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// keyFieldServer records the key import/export/wrap requests that crossed
// the protobuf boundary and answers with distinct, non-empty values, so a
// field an adapter drops in either direction shows up as a zero value
// (go-xkms#3282).
type keyFieldServer struct {
	pb.UnimplementedKeystoreServiceServer
	importReq *pb.ImportKeyRequest
	wrapReq   *pb.WrapKeyRequest
}

func (s *keyFieldServer) ImportKey(_ context.Context, req *pb.ImportKeyRequest) (*pb.ImportKeyResponse, error) {
	s.importReq = req
	return &pb.ImportKeyResponse{Success: true, KeyId: req.GetKeyId()}, nil
}

func (s *keyFieldServer) ExportKey(_ context.Context, req *pb.ExportKeyRequest) (*pb.ExportKeyResponse, error) {
	return &pb.ExportKeyResponse{
		WrappedKey:  []byte("export-ciphertext"),
		Algorithm:   "RSA_AES_KEY_WRAP_SHA_256",
		ImportToken: []byte("export-token"),
		Metadata:    map[string]string{"hash_function": "sha256"},
	}, nil
}

func (s *keyFieldServer) WrapKey(_ context.Context, req *pb.WrapKeyRequest) (*pb.WrapKeyResponse, error) {
	s.wrapReq = req
	return &pb.WrapKeyResponse{
		WrappedKey:  []byte("wrap-ciphertext"),
		Algorithm:   "RSA_AES_KEY_WRAP_SHA_256",
		ImportToken: []byte("wrap-response-token"),
		Metadata:    map[string]string{"duplication": "tpm2"},
	}, nil
}

func newKeyFieldTransport(t *testing.T) (*Transport, *keyFieldServer) {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	srv := grpclib.NewServer()
	rec := &keyFieldServer{}
	pb.RegisterKeystoreServiceServer(srv, rec)
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpclib.NewClient(
		"passthrough:///bufconn",
		grpclib.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpclib.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
		_ = lis.Close()
	})
	return &Transport{
		config:    transport.DefaultConfig(),
		conn:      conn,
		client:    pb.NewKeystoreServiceClient(conn),
		connected: true,
	}, rec
}

// TestExportKey_KeepsImportTokenAndMetadata proves the export response keeps
// the token the backend selects the unwrapping key by, and its metadata.
func TestExportKey_KeepsImportTokenAndMetadata(t *testing.T) {
	tr, _ := newKeyFieldTransport(t)
	resp, err := tr.ExportKey(context.Background(), &transport.ExportKeyRequest{KeyID: "k1", Backend: "software", Algorithm: "RSA_AES_KEY_WRAP_SHA_256"})
	require.NoError(t, err)
	assert.Equal(t, []byte("export-ciphertext"), resp.WrappedKeyMaterial)
	assert.Equal(t, []byte("export-token"), resp.ImportToken)
	assert.Equal(t, map[string]string{"hash_function": "sha256"}, resp.Metadata)
}

// TestImportKey_AESKeySizeReachesKeySize proves --key-type aes
// --aes-key-size 256, which fills AESKeySize and leaves KeySize at zero,
// reaches the service as key_size 256.
func TestImportKey_AESKeySizeReachesKeySize(t *testing.T) {
	tr, rec := newKeyFieldTransport(t)
	_, err := tr.ImportKey(context.Background(), &transport.ImportKeyRequest{
		KeyID: "aes1", Backend: "software", KeyType: "aes", AESKeySize: 256,
		WrappedKeyMaterial: []byte("w"), Algorithm: "RSA_AES_KEY_WRAP_SHA_256",
	})
	require.NoError(t, err)
	require.NotNil(t, rec.importReq)
	assert.Equal(t, int32(256), rec.importReq.GetKeySize())

	// An explicit KeySize wins over AESKeySize.
	_, err = tr.ImportKey(context.Background(), &transport.ImportKeyRequest{
		KeyID: "rsa1", Backend: "software", KeyType: "rsa", KeySize: 2048, AESKeySize: 256,
		WrappedKeyMaterial: []byte("w"), Algorithm: "RSA_AES_KEY_WRAP_SHA_256",
	})
	require.NoError(t, err)
	assert.Equal(t, int32(2048), rec.importReq.GetKeySize())
}

// TestWrapKey_KeepsKeySpecTokenAndMetadata proves the wrap request carries
// the key spec and the response keeps the backend's token and metadata,
// distinct from the request's.
func TestWrapKey_KeepsKeySpecTokenAndMetadata(t *testing.T) {
	tr, rec := newKeyFieldTransport(t)
	resp, err := tr.WrapKey(context.Background(), &transport.WrapKeyRequest{
		Backend: "software", KeyMaterial: []byte("km"), Algorithm: "RSA_AES_KEY_WRAP_SHA_256",
		ImportToken: []byte("wrap-request-token"), WrappingPublicKey: []byte("pub"), KeySpec: "AES_256",
	})
	require.NoError(t, err)
	require.NotNil(t, rec.wrapReq)
	assert.Equal(t, "AES_256", rec.wrapReq.GetKeySpec())
	assert.Equal(t, []byte("wrap-request-token"), rec.wrapReq.GetImportToken())
	assert.Equal(t, []byte("wrap-ciphertext"), resp.WrappedKeyMaterial)
	assert.Equal(t, []byte("wrap-response-token"), resp.ImportToken)
	assert.Equal(t, map[string]string{"duplication": "tpm2"}, resp.Metadata)
}

// ListPIVSlots returns one key-only slot so the adapter test can check that
// has_key survives the protobuf mapping (#3282 finding 1).
func (s *keyFieldServer) ListPIVSlots(_ context.Context, _ *pb.ListPIVSlotsRequest) (*pb.ListPIVSlotsResponse, error) {
	return &pb.ListPIVSlotsResponse{Slots: []*pb.PIVSlotStatus{{Slot: "9d", HasKey: true}}}, nil
}

func TestListPIVSlots_KeepsKeyOnlyOccupancy(t *testing.T) {
	tr, _ := newKeyFieldTransport(t)
	resp, err := tr.ListPIVSlots(context.Background(), &transport.ListPIVSlotsRequest{Backend: "software"})
	require.NoError(t, err)
	require.Len(t, resp.Slots, 1)
	assert.Equal(t, "9d", resp.Slots[0].Slot)
	assert.True(t, resp.Slots[0].HasKey, "a key-only slot must report has_key")
	assert.False(t, resp.Slots[0].HasCert)
}
