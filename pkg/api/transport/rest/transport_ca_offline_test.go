// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package rest

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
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

// caRoutesServicer is what restapi.NewCAHandlers takes: the CA calls
// without the two offline root calls, which the handlers find by type
// assertion.
type caRoutesServicer interface {
	GetCABundle(ctx context.Context, req *transport.GetCABundleRequest) (*transport.GetCABundleResponse, error)
	GetCACertificate(ctx context.Context, req *transport.GetCACertificateRequest) (*transport.GetCACertificateResponse, error)
	SignCSR(ctx context.Context, req *transport.SignCSRRequest) (*transport.SignCSRResponse, error)
	IssueCertificate(ctx context.Context, req *transport.IssueCertificateRequest) (*transport.IssueCertificateResponse, error)
	RevokeCertificate(ctx context.Context, req *transport.RevokeCertificateRequest) (*transport.RevokeCertificateResponse, error)
	GenerateCRL(ctx context.Context, req *transport.GenerateCRLRequest) (*transport.GenerateCRLResponse, error)
	CRL(ctx context.Context) ([]byte, error)
	IsRevoked(ctx context.Context, req *transport.IsRevokedRequest) (*transport.IsRevokedResponse, error)
}

var _ caRoutesServicer = plainCA{}

// offlineRootRoutes mounts the server's own CA handlers on the offline root
// routes pkg/api/rest registers.
func offlineRootRoutes(svc caRoutesServicer) http.Handler {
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

	// A servicer without the offline root calls answers 501 on both
	// routes, through the client and on the wire.
	plain := newPKCS11StateCADTransport(t, offlineRootRoutes(plainCA{t: t}))
	_, err = plain.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), xkms.ErrNotSupported.Error())
	_, err = plain.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.Error(t, err)
	assert.Contains(t, err.Error(), xkms.ErrNotSupported.Error())
}

// plainCA is a CA servicer with only the CA calls that predate the offline
// root: the methods the CA handlers took before it, and none of the two
// offline root calls. Each method fails the test if called.
type plainCA struct{ t *testing.T }

func (p plainCA) called(name string) error {
	p.t.Errorf("plainCA.%s called", name)
	return fmt.Errorf("plainCA.%s", name)
}

func (p plainCA) GetCABundle(context.Context, *transport.GetCABundleRequest) (*transport.GetCABundleResponse, error) {
	return nil, p.called("GetCABundle")
}

func (p plainCA) GetCACertificate(context.Context, *transport.GetCACertificateRequest) (*transport.GetCACertificateResponse, error) {
	return nil, p.called("GetCACertificate")
}

func (p plainCA) SignCSR(context.Context, *transport.SignCSRRequest) (*transport.SignCSRResponse, error) {
	return nil, p.called("SignCSR")
}

func (p plainCA) IssueCertificate(context.Context, *transport.IssueCertificateRequest) (*transport.IssueCertificateResponse, error) {
	return nil, p.called("IssueCertificate")
}

func (p plainCA) RevokeCertificate(context.Context, *transport.RevokeCertificateRequest) (*transport.RevokeCertificateResponse, error) {
	return nil, p.called("RevokeCertificate")
}

func (p plainCA) GenerateCRL(context.Context, *transport.GenerateCRLRequest) (*transport.GenerateCRLResponse, error) {
	return nil, p.called("GenerateCRL")
}

func (p plainCA) CRL(context.Context) ([]byte, error) {
	return nil, p.called("CRL")
}

func (p plainCA) IsRevoked(context.Context, *transport.IsRevokedRequest) (*transport.IsRevokedResponse, error) {
	return nil, p.called("IsRevoked")
}

// TestOfflineRoot_PlainServicerAnswers501 drives the handlers directly, so a
// panic in a handler fails the test instead of reading as a closed
// connection: a servicer without the two offline root calls gets HTTP 501
// on both routes.
func TestOfflineRoot_PlainServicerAnswers501(t *testing.T) {
	h := restapi.NewCAHandlers(plainCA{t: t}, nil)
	for _, tc := range []struct {
		name   string
		handle http.HandlerFunc
		req    *http.Request
	}{
		{"requests", h.HandleOfflineSigningRequests, httptest.NewRequest(http.MethodGet, "/api/v1/ca/offline/requests", nil)},
		{"import", h.HandleImportIssuedCA, httptest.NewRequest(http.MethodPost, "/api/v1/ca/offline/import", strings.NewReader(`{"certificate_pem":"Y2VydA=="}`))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			require.NotPanics(t, func() { tc.handle(rec, tc.req) })
			assert.Equal(t, http.StatusNotImplemented, rec.Code)
		})
	}
}
