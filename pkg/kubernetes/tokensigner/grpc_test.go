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

//go:build kubernetes

package tokensigner_test

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"

	grpcapi "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	grpctransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/tokensigner"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newGRPCKeyService serves a real key service, whose default backend is
// "software", through xkmsd's gRPC service on a loopback listener, and
// returns a connected gRPC transport client for it.
func newGRPCKeyService(t *testing.T) *grpctransport.Transport {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.NewMemory()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	svc, err := xkms.NewService(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"software": backend},
		DefaultBackend: "software",
		KeyUseAudit:    audittest.Discard{},
	})
	if err != nil {
		t.Fatal(err)
	}
	versions, err := keyversion.NewStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatal(err)
	}
	svc.SetKeyVersionStore(versions)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Calls arrive as the platform: the service refuses a call with no
	// identity (#2664), as xkmsd's auth interceptor never sends one.
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(_ context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(systemCallerCtx(), req)
	}))
	pb.RegisterKeystoreServiceServer(srv, grpcapi.NewService(nil, nil, svc))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	client, err := grpctransport.New(transport.WithAddress(lis.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestSign_DefaultBackendOverGRPC leaves Config.Backend empty, as documented
// for the service's default backend: the signature request names the backend
// the version listing resolved, which the gRPC Sign handler requires.
func TestSign_DefaultBackendOverGRPC(t *testing.T) {
	client := newGRPCKeyService(t)
	generateECDSA(t, client, "sa-signer", "P-256")

	svc, err := tokensigner.New(context.Background(), &tokensigner.Config{
		Client: client, KeyID: "sa-signer", MaxTokenLifetime: time.Hour,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	payload := claims(t)
	token := signToken(t, svc, payload)
	if kid := verifyWithFetchedKeys(t, svc, token, payload); kid != "sa-signer/1" {
		t.Fatalf("kid %q, want sa-signer/1", kid)
	}
}

// TestSign_RotationBetweenHeaderAndSignatureOverGRPC rotates the key
// between the version listing and Sign over the gRPC transport: the
// service's version conflict reaches the signer as
// keyversion.ErrVersionConflict, so the token is signed again with the new
// version instead of the first refusal being returned.
func TestSign_RotationBetweenHeaderAndSignatureOverGRPC(t *testing.T) {
	client := &rotatingClient{Client: newGRPCKeyService(t), t: t}
	generateECDSA(t, client.Client, "sa-signer", "P-256")
	svc := newSigner(t, client, "sa-signer")
	client.signs.Store(0)

	client.rotations.Store(1)
	payload := claims(t)
	token := signToken(t, svc, payload)
	if kid := verifyWithFetchedKeys(t, svc, token, payload); kid != "sa-signer/2" {
		t.Fatalf("kid %q, want sa-signer/2: the version the rotation made current signed", kid)
	}
	if got := client.signs.Load(); got != 2 {
		t.Fatalf("%d signatures, want 2: one refused for naming the old version, one kept", got)
	}
}
