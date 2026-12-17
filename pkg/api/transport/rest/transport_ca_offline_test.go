// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package rest

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// offlineRootServicer is a CA servicer of a CA under an offline root: it
// lists one waiting child and imports a certificate unless refuse is set.
type offlineRootServicer struct {
	caHandlerServicer
	refuse   bool
	imported []byte
}

func (f *offlineRootServicer) OfflineSigningRequests(_ context.Context, _ *transport.OfflineSigningRequestsRequest) (*transport.OfflineSigningRequestsResponse, error) {
	return &transport.OfflineSigningRequestsResponse{
		Requests: []transport.OfflineSigningRequest{{CommonName: "Issuing CA", CSRPEM: []byte("csr")}},
		Awaiting: []string{"Issuing CA"},
	}, nil
}

func (f *offlineRootServicer) ImportIssuedCA(_ context.Context, req *transport.ImportIssuedCARequest) (*transport.ImportIssuedCAResponse, error) {
	if f.refuse {
		return nil, fmt.Errorf("%w: wrong issuer", ca.ErrIssuedCARefused)
	}
	f.imported = req.CertificatePEM
	return &transport.ImportIssuedCAResponse{CommonName: "Issuing CA", Awaiting: []string{}}, nil
}

// caHandlerServicer is the servicer restapi.NewCAHandlers takes.
type caHandlerServicer interface {
	transport.CAServicer
	CRL(ctx context.Context) ([]byte, error)
}

// offlineRootRoutes mounts the server's own CA handlers on the offline root
// routes pkg/api/rest registers.
func offlineRootRoutes(svc caHandlerServicer) http.Handler {
	h := restapi.NewCAHandlers(svc, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/ca/offline/requests", h.HandleOfflineSigningRequests)
	mux.HandleFunc("POST /api/v1/ca/offline/import", h.HandleImportIssuedCA)
	return mux
}

// TestOfflineRoot_Parity proves the REST client reads the signing
// requests and the import result the server's handlers write, sends the
// certificate the handler decodes, refuses a nil import request, and returns
// the server's refusal and its 501 for a servicer without offline root
// support as errors.
func TestOfflineRoot_Parity(t *testing.T) {
	svc := &offlineRootServicer{}
	tr := newPKCS11StateCADTransport(t, offlineRootRoutes(svc))
	ctx := context.Background()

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

	svc.refuse = true
	_, err = tr.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "wrong issuer")

	type plainCA struct{ caHandlerServicer }
	plain := newPKCS11StateCADTransport(t, offlineRootRoutes(plainCA{}))
	_, err = plain.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
	require.Error(t, err)
	_, err = plain.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.Error(t, err)
}
