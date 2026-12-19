// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package quic

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// offlineRootRoutes serves the offline root routes pkg/api/rest registers
// (that package imports this one, so the test cannot mount its handlers):
// the list answers with the server's response type, the import decodes the
// server's request type, and a refused certificate answers 400 as
// the server maps ca.ErrIssuedCARefused. With supported unset both answer 501 as a
// servicer without offline root support does.
type offlineRootRoutes struct {
	supported bool
	refuse    bool
	imported  []byte
}

func (o *offlineRootRoutes) handler() http.Handler {
	mux := http.NewServeMux()
	fail := func(w http.ResponseWriter, status int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	mux.HandleFunc("GET /api/v1/ca/offline/requests", func(w http.ResponseWriter, _ *http.Request) {
		if !o.supported {
			fail(w, http.StatusNotImplemented, "operation not supported")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(transport.OfflineSigningRequestsResponse{
			Requests: []transport.OfflineSigningRequest{{CommonName: "Issuing CA", CSRPEM: []byte("csr")}},
			Awaiting: []string{"Issuing CA"},
		})
	})
	mux.HandleFunc("POST /api/v1/ca/offline/import", func(w http.ResponseWriter, r *http.Request) {
		if !o.supported {
			fail(w, http.StatusNotImplemented, "operation not supported")
			return
		}
		var req transport.ImportIssuedCARequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			fail(w, http.StatusBadRequest, "invalid request")
			return
		}
		if o.refuse {
			fail(w, http.StatusBadRequest, "issued CA certificate refused: wrong issuer")
			return
		}
		o.imported = req.CertificatePEM
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(transport.ImportIssuedCAResponse{CommonName: "Issuing CA", Awaiting: []string{}})
	})
	return mux
}

// TestOfflineRoot_Parity proves the QUIC client reads the signing
// requests and the import result the server's types carry, sends the
// certificate the server's request type decodes, refuses a nil import request, and returns
// the server's refusal and its 501 for a servicer without offline root
// support as errors.
func TestOfflineRoot_Parity(t *testing.T) {
	svc := &offlineRootRoutes{supported: true}
	tr := newPKCS11StateCADTransport(t, svc.handler())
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

	plain := newPKCS11StateCADTransport(t, (&offlineRootRoutes{}).handler())
	_, err = plain.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
	require.Error(t, err)
	_, err = plain.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.Error(t, err)
}
