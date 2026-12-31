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
	"encoding/pem"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// This file covers servicerBundleSource.CABundle in service_ca_bundle.go
// (go-xkms #705, batch A): GetCABundle's fallback path when no CABundler is
// set via SetCABundler but a CA implementing the transport-shaped
// GetCABundle method is set via SetCA. That adapter path had no test.

// mockGRPCCABundleServicer implements ONLY grpcCABundleServicer (not
// caBundleSource) so GetCABundle's type switch is forced into the
// servicerBundleSource branch rather than the direct caBundleSource one.
type mockGRPCCABundleServicer struct {
	bundlePEM []byte
	err       error
}

func (m *mockGRPCCABundleServicer) GetCABundle(_ context.Context, _ *transport.GetCABundleRequest) (*transport.GetCABundleResponse, error) {
	if m.err != nil {
		return nil, m.err
	}
	return &transport.GetCABundleResponse{BundlePEM: m.bundlePEM, ContentType: ContentTypePEMCertificateChain}, nil
}

func TestServiceGetCABundle_ServicerAdapterPath(t *testing.T) {
	cert, _ := createTestRootCACert(t)
	bundlePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})

	svc := newTestService()
	svc.SetCA(&mockGRPCCABundleServicer{bundlePEM: bundlePEM})

	resp, err := svc.GetCABundle(systemCallerCtx(), &pb.GetCABundleRequest{})
	require.NoError(t, err)
	assert.Equal(t, bundlePEM, resp.BundlePem)
	require.Len(t, resp.Certificates, 1)
	assert.Equal(t, cert.Raw, resp.Certificates[0])
}

func TestServiceGetCABundle_ServicerAdapterPropagatesError(t *testing.T) {
	svc := newTestService()
	svc.SetCA(&mockGRPCCABundleServicer{err: errors.New("ca unavailable")})

	_, err := svc.GetCABundle(systemCallerCtx(), &pb.GetCABundleRequest{})
	require.Error(t, err)
}

// TestServiceGetCABundle_ServicerAdapterStatus is #2664: a CA servicer that
// refuses a call for carrying no identity is answered Unauthenticated, as the
// other CA calls answer it, and any other failure stays Internal.
func TestServiceGetCABundle_ServicerAdapterStatus(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		code    codes.Code
		message string
	}{
		{"no caller identity", fmt.Errorf("get ca bundle: %w", auth.ErrUnauthenticated), codes.Unauthenticated, ErrAuthenticationRequired.Error()},
		{"other failure", errors.New("ca unavailable"), codes.Internal, "failed to get CA bundle: ca unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService()
			svc.SetCA(&mockGRPCCABundleServicer{err: tt.err})

			_, err := svc.GetCABundle(systemCallerCtx(), &pb.GetCABundleRequest{})
			assert.Equal(t, tt.code, status.Code(err))
			assert.Equal(t, tt.message, status.Convert(err).Message())
		})
	}
}

// countingCABundler is a raw bundle provider that counts the calls it gets.
type countingCABundler struct {
	mockCABundler
	calls int
}

func (c *countingCABundler) CABundle() ([]byte, error) {
	c.calls++
	return c.mockCABundler.CABundle()
}

// TestServiceGetCABundle_NoIdentityRefusedFirst is #2664: a call with no
// caller identity is answered Unauthenticated before a bundle source is
// selected, so neither a raw provider nor a missing one changes the answer.
func TestServiceGetCABundle_NoIdentityRefusedFirst(t *testing.T) {
	requireRefused := func(t *testing.T, svc *Service) {
		t.Helper()
		resp, err := svc.GetCABundle(context.Background(), &pb.GetCABundleRequest{})
		assert.Nil(t, resp)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
		assert.Equal(t, ErrAuthenticationRequired.Error(), status.Convert(err).Message())
	}

	t.Run("raw provider", func(t *testing.T) {
		cert, _ := createTestRootCACert(t)
		provider := &countingCABundler{mockCABundler: mockCABundler{
			bundle: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
		}}
		svc := newTestService()
		svc.SetCABundler(provider)

		requireRefused(t, svc)
		assert.Zero(t, provider.calls, "the provider must not be called without an identity")

		_, err := svc.GetCABundle(systemCallerCtx(), &pb.GetCABundleRequest{})
		require.NoError(t, err)
		assert.Equal(t, 1, provider.calls, "control: a caller with an identity reaches the provider")
	})

	t.Run("no provider", func(t *testing.T) {
		requireRefused(t, newTestService())
	})
}
