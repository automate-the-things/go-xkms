package grpc

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// offlineServerCA is a CA under an offline root: only the offline-root
// methods are served, the rest of provider.CA is never reached.
type offlineServerCA struct {
	provider.CA
	imported []byte
}

func (c *offlineServerCA) OfflineSigningRequests(context.Context) ([]provider.OfflineSigningRequest, error) {
	return []provider.OfflineSigningRequest{{CommonName: "Offline Issuing CA", CSR: []byte("csr")}}, nil
}

func (c *offlineServerCA) ImportIssuedCA(_ context.Context, cert []byte) (string, error) {
	c.imported = cert
	return "Offline Issuing CA", nil
}

func (c *offlineServerCA) AwaitingIssuedCA(context.Context) ([]string, error) { return nil, nil }

// NewServer binds the configured service as the CA servicer, so both
// offline-root RPCs reach the CA on a standalone server (#3400).
func TestNewServer_ServesTheOfflineRootRPCs(t *testing.T) {
	ctx := systemCallerCtx()
	ca := &offlineServerCA{}
	svc := &xkms.XKMSService{}
	svc.SetCA(ca)
	server, err := NewServer(&ServerConfig{Authenticator: auth.NewNoOpAuthenticator(), Logger: discardLogger(), XKMSService: svc})
	require.NoError(t, err)

	listed, err := server.service.OfflineSigningRequests(ctx, &pb.OfflineSigningRequestsRequest{})
	require.NoError(t, err)
	require.Len(t, listed.GetRequests(), 1)
	assert.Equal(t, "Offline Issuing CA", listed.GetRequests()[0].GetCommonName())

	imported, err := server.service.ImportIssuedCA(ctx, &pb.ImportIssuedCARequest{CertificatePem: []byte("pem")})
	require.NoError(t, err)
	assert.Equal(t, "Offline Issuing CA", imported.GetCommonName())
	assert.Equal(t, []byte("pem"), ca.imported)
}

// A service that composed no CA gets no CA surface: Unavailable, as before,
// for a caller with an identity.
func TestNewServer_NoCAStaysUnavailable(t *testing.T) {
	server, err := NewServer(&ServerConfig{Authenticator: auth.NewNoOpAuthenticator(), Logger: discardLogger(), XKMSService: &xkms.XKMSService{}})
	require.NoError(t, err)
	_, err = server.service.OfflineSigningRequests(systemCallerCtx(), &pb.OfflineSigningRequestsRequest{})
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err))
}
