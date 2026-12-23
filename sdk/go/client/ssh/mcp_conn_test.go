package ssh

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
)

// TestMCPConn_Refusals proves mcpConn refuses values that are not protobuf
// messages, streams, and calls on a session that is not connected, each as a
// *ProtocolError keeping its cause.
func TestMCPConn_Refusals(t *testing.T) {
	conn := &mcpConn{client: mcptool.NewClient(nil)}
	ctx := context.Background()
	const method = pb.KeystoreService_SSHGetKey_FullMethodName
	_, streamErr := conn.NewStream(ctx, &grpc.StreamDesc{}, "/xkms.v1.KeystoreService/Any")

	for name, tc := range map[string]struct{ err, want error }{
		"request":       {conn.Invoke(ctx, method, "not proto", &pb.SSHKeyResponse{}), errMCPNotProtoMessage},
		"reply":         {conn.Invoke(ctx, method, &pb.SSHKeyRef{}, "not proto"), errMCPNotProtoMessage},
		"not connected": {conn.Invoke(ctx, method, &pb.SSHKeyRef{}, &pb.SSHKeyResponse{}), mcptool.ErrNotConnected},
		"stream":        {streamErr, errMCPStreamingUnsupported},
	} {
		var protoErr *ProtocolError
		if !errors.As(tc.err, &protoErr) || !errors.Is(tc.err, tc.want) {
			t.Errorf("%s: got %T %v, want a *ProtocolError wrapping %v", name, tc.err, tc.err, tc.want)
		}
	}
}
