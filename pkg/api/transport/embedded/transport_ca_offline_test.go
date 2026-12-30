// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package embedded

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

var errIssuedCARefused = errors.New("issued CA certificate refused")

// offlineRootService is the in-process service of a CA under an offline
// root: one waiting child, and an import that completes it unless the
// certificate is "refused".
type offlineRootService struct {
	mockService
	imported []byte
}

func (s *offlineRootService) OfflineSigningRequests(_ context.Context, _ *transport.OfflineSigningRequestsRequest) (*transport.OfflineSigningRequestsResponse, error) {
	return &transport.OfflineSigningRequestsResponse{
		Requests: []transport.OfflineSigningRequest{{CommonName: "Issuing CA", CSRPEM: []byte("csr")}},
		Awaiting: []string{"Issuing CA"},
	}, nil
}

func (s *offlineRootService) ImportIssuedCA(_ context.Context, req *transport.ImportIssuedCARequest) (*transport.ImportIssuedCAResponse, error) {
	if string(req.CertificatePEM) == "refused" {
		return nil, errIssuedCARefused
	}
	s.imported = req.CertificatePEM
	return &transport.ImportIssuedCAResponse{CommonName: "Issuing CA", Awaiting: []string{}}, nil
}

// TestOfflineRoot_Parity proves the embedded client returns the service's
// offline root results, hands it the certificate, refuses a nil import
// request and a call after Close, and returns the service's refusal.
func TestOfflineRoot_Parity(t *testing.T) {
	svc := &offlineRootService{}
	tr, err := New(svc)
	require.NoError(t, err)
	ctx := context.Background()

	require.NoError(t, tr.Connect(ctx))

	list, err := tr.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
	require.NoError(t, err)
	assert.Equal(t, []transport.OfflineSigningRequest{{CommonName: "Issuing CA", CSRPEM: []byte("csr")}}, list.Requests)
	assert.Equal(t, []string{"Issuing CA"}, list.Awaiting)

	imp, err := tr.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.NoError(t, err)
	assert.Equal(t, "Issuing CA", imp.CommonName)
	assert.Empty(t, imp.Awaiting)
	assert.Equal(t, []byte("cert"), svc.imported)

	_, err = tr.ImportIssuedCA(ctx, nil)
	require.ErrorIs(t, err, transport.ErrInvalidRequest)

	_, err = tr.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("refused")})
	require.ErrorIs(t, err, errIssuedCARefused)

	require.NoError(t, tr.Close())
	_, err = tr.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
	require.ErrorIs(t, err, ErrNotConnected)
	_, err = tr.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.ErrorIs(t, err, ErrNotConnected)
}
