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
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

// removedIssueEKMethod is the full method name of the RPC go-xkms#2876
// removed. An old client still calling it must get Unimplemented.
const removedIssueEKMethod = "/xkms.v1.KeystoreService/IssueEKCertificate"

// TestIssueEKCertificate_RemovedRPC proves that a caller holding only
// certs:issue cannot obtain an EK certificate over gRPC (go-xkms#2876, owner
// ruling 1965).
//
// TCG EK Credential Profile for TPM Family 2.0, Version 2.6, §2.2: the
// issuer of an EK credential must satisfy itself that the EK is resident in
// a genuine TPM before it signs the credential. A certs:issue caller submits
// a bare public key with no evidence, so the server cannot satisfy that rule;
// the RPC is gone and EK certificates come only from ACME endorse-01 and the
// platform's own in-process path.
func TestIssueEKCertificate_RemovedRPC(t *testing.T) {
	for _, m := range pb.KeystoreService_ServiceDesc.Methods {
		assert.NotEqual(t, "IssueEKCertificate", m.MethodName,
			"KeystoreService must not register an EK issuance RPC")
	}

	svc := NewService(nil, nil, nil)
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	pb.RegisterKeystoreServiceServer(srv, svc)
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
	})

	err = conn.Invoke(context.Background(), removedIssueEKMethod, &emptypb.Empty{}, &emptypb.Empty{})
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code(), "the removed EK RPC must answer Unimplemented, got %v", err)
}
