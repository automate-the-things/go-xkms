// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package grpc

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/internal/keystoredesc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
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


// recordingDenyAuthenticator refuses every call it sees and records the full
// method of each: it stands for the first gate a resolved RPC meets on the
// TCP listener NewServer builds.
type recordingDenyAuthenticator struct {
	mu   sync.Mutex
	seen []string
}

func (a *recordingDenyAuthenticator) AuthenticateHTTP(*http.Request) (*auth.Identity, error) {
	return nil, errors.New("denied")
}

func (a *recordingDenyAuthenticator) AuthenticateGRPC(ctx context.Context, _ metadata.MD) (*auth.Identity, error) {
	method, _ := grpc.Method(ctx)
	a.mu.Lock()
	a.seen = append(a.seen, method)
	a.mu.Unlock()
	return nil, errors.New("denied")
}

func (a *recordingDenyAuthenticator) Name() string { return "recording-deny" }

func (a *recordingDenyAuthenticator) methods() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.seen...)
}

// The standalone TCP listener NewServer builds answers the disabled
// IssueAKCertificate RPC Unimplemented, as an unknown RPC, and never runs its
// authentication gate for it; IssueEKCertificate still reaches the gate
// (#3140).
func TestNewServer_DisabledIssueAKCertificateAnsweredAsUnknown(t *testing.T) {
	setupXKMSForTest(t)
	defer xkms.Reset()

	authn := &recordingDenyAuthenticator{}
	server, err := NewServer(&ServerConfig{
		Host:          "127.0.0.1",
		Port:          0,
		Authenticator: authn,
		Logger:        discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}
	serverErrCh := make(chan error, 1)
	go func() { serverErrCh <- server.Start() }()
	defer func() {
		if err := server.Stop(); err != nil {
			t.Errorf("Stop() error = %v", err)
		}
	}()
	waitForListener(t, server, 5*time.Second)

	conn, err := grpc.NewClient(net.JoinHostPort("127.0.0.1", strconv.Itoa(server.Port())),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	unknown := "/" + pb.KeystoreService_ServiceDesc.ServiceName + "/NoSuchMethod"
	if got := invokeCode(t, conn, unknown); got != codes.Unimplemented {
		t.Fatalf("unknown RPC code = %v, want Unimplemented", got)
	}
	if got := invokeCode(t, conn, pb.KeystoreService_IssueAKCertificate_FullMethodName); got != codes.Unimplemented {
		t.Fatalf("IssueAKCertificate code = %v, want Unimplemented (as an unknown RPC)", got)
	}
	if got := invokeCode(t, conn, pb.KeystoreService_IssueEKCertificate_FullMethodName); got != codes.Unauthenticated {
		t.Fatalf("IssueEKCertificate code = %v, want Unauthenticated from the gate", got)
	}
	seen := authn.methods()
	if len(seen) != 1 || seen[0] != pb.KeystoreService_IssueEKCertificate_FullMethodName {
		t.Fatalf("authentication gate saw %v, want only %s", seen, pb.KeystoreService_IssueEKCertificate_FullMethodName)
	}
}
