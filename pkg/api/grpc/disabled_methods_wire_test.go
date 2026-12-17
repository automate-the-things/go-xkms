// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package grpc

import (
	"context"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/internal/keystoredesc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

// denyAllInterceptor stands for a listener's per-RPC permission gate: it runs
// only for a method the server resolves, never for one it does not register.
func denyAllInterceptor(context.Context, any, *grpc.UnaryServerInfo, grpc.UnaryHandler) (any, error) {
	return nil, status.Error(codes.PermissionDenied, "denied by the permission gate")
}

// serveKeystore serves desc behind denyAllInterceptor and returns a client
// connection to it.
func serveKeystore(t *testing.T, desc *grpc.ServiceDesc) *grpc.ClientConn {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer(grpc.UnaryInterceptor(denyAllInterceptor))
	srv.RegisterService(desc, NewService(nil, nil, nil))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
		<-done
	})
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func invokeCode(t *testing.T, conn *grpc.ClientConn, method string) codes.Code {
	t.Helper()
	err := conn.Invoke(context.Background(), method, &pb.IssueAKCertificateRequest{
		CommonName: "ak", PublicKey: []byte("key"),
	}, &pb.IssueAKCertificateResponse{})
	return status.Code(err)
}

// The disabled IssueAKCertificate RPC is absent from the registered
// descriptor: through a listener whose permission gate denies every resolved
// call, it is answered Unimplemented, exactly as an unknown RPC is (#3140).
func TestServiceDesc_DisabledMethodAnsweredAsUnknown(t *testing.T) {
	conn := serveKeystore(t, keystoredesc.ServiceDesc())

	unknown := "/" + pb.KeystoreService_ServiceDesc.ServiceName + "/NoSuchMethod"
	if got := invokeCode(t, conn, unknown); got != codes.Unimplemented {
		t.Fatalf("unknown RPC code = %v, want Unimplemented", got)
	}
	if got := invokeCode(t, conn, pb.KeystoreService_IssueAKCertificate_FullMethodName); got != codes.Unimplemented {
		t.Fatalf("IssueAKCertificate code = %v, want Unimplemented (as an unknown RPC)", got)
	}
	// A registered method still reaches the gate.
	if got := invokeCode(t, conn, pb.KeystoreService_IssueEKCertificate_FullMethodName); got != codes.PermissionDenied {
		t.Fatalf("IssueEKCertificate code = %v, want PermissionDenied from the gate", got)
	}
}

// Control: registered under the generated descriptor, the same listener
// answers the disabled RPC from its permission gate, which is the difference
// ServiceDesc removes.
func TestServiceDesc_GeneratedDescriptorReachesGate(t *testing.T) {
	conn := serveKeystore(t, &pb.KeystoreService_ServiceDesc)
	if got := invokeCode(t, conn, pb.KeystoreService_IssueAKCertificate_FullMethodName); got != codes.PermissionDenied {
		t.Fatalf("IssueAKCertificate code = %v, want PermissionDenied under the generated descriptor", got)
	}
}
