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
	"crypto"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// signCountingBackend counts the signatures its keys produce.
type signCountingBackend struct {
	xkms.Backend
	signs *atomic.Int32
}

func (b signCountingBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	s, err := b.Backend.Signer(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return countedSigner{Signer: s, signs: b.signs}, nil
}

type countedSigner struct {
	crypto.Signer
	signs *atomic.Int32
}

func (s countedSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signs.Add(1)
	return s.Signer.Sign(rand, digest, opts)
}

// TestSign_StalePinsSignNothing checks finding #3468 over gRPC: the
// key_version and signature_algorithm a caller checked reach the service,
// which refuses a version a rotation replaced, or another scheme, with
// FailedPrecondition before the backend signs anything.
func TestSign_StalePinsSignNothing(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	backend, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	ks, err := xkms.New(&xkms.BackendConfig{Backend: backend, CertStorage: storage.New()})
	require.NoError(t, err)
	var signs atomic.Int32
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"software": signCountingBackend{Backend: ks, signs: &signs}},
		DefaultBackend: "software",
		KeyUseAudit:    audittest.Discard{},
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	wireKeyVersionStore(t)

	lis := bufconn.Listen(1 << 20)
	// Calls arrive as the platform: the service refuses a call with no
	// identity (#2664), as the auth interceptor never sends one.
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(_ context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(systemCallerCtx(), req)
	}))
	pb.RegisterKeystoreServiceServer(srv, NewService(nil, nil, svc))
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
	})
	client := pb.NewKeystoreServiceClient(conn)
	ctx := context.Background()

	_, err = client.GenerateKey(ctx, &pb.GenerateKeyRequest{KeyId: "k", Backend: "software", KeyType: "signing", Algorithm: "ecdsa"})
	require.NoError(t, err)
	sign := func(version uint32, scheme string) (*pb.SignResponse, error) {
		return client.Sign(ctx, &pb.SignRequest{KeyId: "k", Backend: "software", Data: []byte("d"), Hash: "SHA-256", KeyVersion: version, SignatureAlgorithm: scheme})
	}
	resp, err := sign(1, "ECDSA-SHA256")
	require.NoError(t, err, "the checked version and scheme sign")
	assert.Equal(t, uint32(1), resp.GetKeyVersion())
	require.Equal(t, int32(1), signs.Load())

	_, err = client.RotateKey(ctx, &pb.RotateKeyRequest{KeyId: "k", Backend: "software"})
	require.NoError(t, err)
	for name, pin := range map[string]struct {
		version uint32
		scheme  string
	}{
		"stale version": {1, "ECDSA-SHA256"},
		"other scheme":  {2, "ECDSA-SHA384"},
	} {
		resp, err := sign(pin.version, pin.scheme)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), name)
		assert.Nil(t, resp, name)
	}
	assert.Equal(t, int32(1), signs.Load(), "a refused pin reaches no backend signature")

	resp, err = sign(2, "ECDSA-SHA256")
	require.NoError(t, err)
	assert.Equal(t, uint32(2), resp.GetKeyVersion())
	assert.Equal(t, "SHA-256", resp.GetHash(), "the response names the hash the signature covers")
	assert.Equal(t, int32(2), signs.Load())
}
