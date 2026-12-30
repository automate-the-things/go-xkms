// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package quic

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// TestAttestationAppraisal_RefusesANilRequest refuses a nil request before
// any round trip.
func TestAttestationAppraisal_RefusesANilRequest(t *testing.T) {
	tr, cleanup := newMockTransport(t)
	defer cleanup()
	ctx := context.Background()
	_, err := tr.PutAttestationEndorsement(ctx, nil)
	assert.ErrorIs(t, err, wire.ErrNilRequest)
	assert.ErrorIs(t, tr.DeleteAttestationEndorsement(ctx, nil), wire.ErrNilRequest)
	_, err = tr.PutAttestationReferenceValues(ctx, nil)
	assert.ErrorIs(t, err, wire.ErrNilRequest)
	_, err = tr.GetAttestationReferenceValues(ctx, nil)
	assert.ErrorIs(t, err, wire.ErrNilRequest)
	assert.ErrorIs(t, tr.DeleteAttestationReferenceValues(ctx, nil), wire.ErrNilRequest)
	_, err = tr.AppraiseAttestationQuote(ctx, nil)
	assert.ErrorIs(t, err, wire.ErrNilRequest)
}

// TestAttestationAppraisal_ListOverTheLimitIsNotSent refuses an IMA list over
// the body limit before any round trip.
func TestAttestationAppraisal_ListOverTheLimitIsNotSent(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a list over the limit reached the server")
	}))
	defer srv.Close()
	tr := &Transport{config: transport.DefaultConfig(), httpClient: srv.Client(), baseURL: srv.URL, connected: true}
	_, err := tr.AppraiseAttestationQuote(t.Context(), &transport.AppraiseAttestationQuoteRequest{IMALog: make([]byte, 3<<20)})
	assert.ErrorContains(t, err, "the limit is 4194304 bytes")
}

// TestAttestationAppraisal_NotConnected refuses every method before dialing.
func TestAttestationAppraisal_NotConnected(t *testing.T) {
	tr := newDisconnected(t)
	ctx := context.Background()
	calls := map[string]func() error{
		"put endorsement": func() error {
			_, err := tr.PutAttestationEndorsement(ctx, &transport.PutAttestationEndorsementRequest{Name: "root"})
			return err
		},
		"list endorsements": func() error {
			_, err := tr.ListAttestationEndorsements(ctx, &transport.ListAttestationEndorsementsRequest{})
			return err
		},
		"delete endorsement": func() error {
			return tr.DeleteAttestationEndorsement(ctx, &transport.DeleteAttestationEndorsementRequest{Name: "root"})
		},
		"put reference values": func() error {
			_, err := tr.PutAttestationReferenceValues(ctx, &transport.PutAttestationReferenceValuesRequest{Name: "golden"})
			return err
		},
		"get reference values": func() error {
			_, err := tr.GetAttestationReferenceValues(ctx, &transport.GetAttestationReferenceValuesRequest{Name: "golden"})
			return err
		},
		"list reference values": func() error {
			_, err := tr.ListAttestationReferenceValues(ctx)
			return err
		},
		"delete reference values": func() error {
			return tr.DeleteAttestationReferenceValues(ctx, &transport.DeleteAttestationReferenceValuesRequest{Name: "golden"})
		},
		"appraise": func() error {
			_, err := tr.AppraiseAttestationQuote(ctx, &transport.AppraiseAttestationQuoteRequest{ReferenceValues: "golden"})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) { assert.ErrorIs(t, call(), ErrNotConnected) })
	}
}

// TestAttestationAppraisal_RoundTrip sends every operation to a real HTTP/3
// listener and checks the request the server read and the response the
// transport decoded.
func TestAttestationAppraisal_RoundTrip(t *testing.T) {
	const (
		endorsementJSON = `{"name":"root","kind":"ak-root","certificate_pem":"cGVt","created_at":"2026-01-02T03:04:05Z"}`
		valuesJSON      = `{"name":"golden","manifest_id":"m1","signer":"release","pcr_indices":[0,7],"stored_at":"2026-01-02T03:04:05Z"}`
	)
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	endorsement := &transport.AttestationEndorsement{
		Name: "root", Kind: appraisal.EndorsementAKRoot, CertificatePEM: []byte("pem"), CreatedAt: at,
	}
	values := &transport.AttestationReferenceValues{
		Name: "golden", ManifestID: "m1", Signer: "release", PCRIndices: []uint32{0, 7}, StoredAt: at,
	}

	cases := []struct {
		name        string
		status      int
		response    string
		call        func(context.Context, *Transport) (any, error)
		wantRequest string
		wantBody    string
		want        any
	}{
		{
			name: "put endorsement", status: http.StatusOK, response: endorsementJSON,
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return tr.PutAttestationEndorsement(ctx, &transport.PutAttestationEndorsementRequest{
					Name: "root", Kind: appraisal.EndorsementAKRoot, CertificatePEM: []byte("pem"),
				})
			},
			wantRequest: "PUT /api/v1/attestation/endorsements",
			wantBody:    `{"name":"root","kind":"ak-root","certificate_pem":"cGVt"}`,
			want:        endorsement,
		},
		{
			name: "list endorsements", status: http.StatusOK, response: `{"endorsements":[` + endorsementJSON + `]}`,
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return tr.ListAttestationEndorsements(ctx, &transport.ListAttestationEndorsementsRequest{Kind: appraisal.EndorsementAKRoot})
			},
			wantRequest: "GET /api/v1/attestation/endorsements?kind=ak-root",
			want: &transport.ListAttestationEndorsementsResponse{
				Endorsements: []*transport.AttestationEndorsement{endorsement},
			},
		},
		{
			name: "delete endorsement", status: http.StatusNoContent,
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return nil, tr.DeleteAttestationEndorsement(ctx, &transport.DeleteAttestationEndorsementRequest{Name: "root"})
			},
			wantRequest: "DELETE /api/v1/attestation/endorsements?name=root",
		},
		{
			name: "put reference values", status: http.StatusOK, response: valuesJSON,
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return tr.PutAttestationReferenceValues(ctx, &transport.PutAttestationReferenceValuesRequest{
					Name: "golden", SignedCoRIM: []byte("corim"),
				})
			},
			wantRequest: "PUT /api/v1/attestation/reference-values",
			wantBody:    `{"name":"golden","signed_corim":"Y29yaW0="}`,
			want:        values,
		},
		{
			name: "get reference values", status: http.StatusOK, response: valuesJSON,
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return tr.GetAttestationReferenceValues(ctx, &transport.GetAttestationReferenceValuesRequest{Name: "golden"})
			},
			wantRequest: "GET /api/v1/attestation/reference-values/entry?name=golden",
			want:        values,
		},
		{
			name: "list reference values", status: http.StatusOK, response: `{"reference_values":[` + valuesJSON + `]}`,
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return tr.ListAttestationReferenceValues(ctx)
			},
			wantRequest: "GET /api/v1/attestation/reference-values",
			want: &transport.ListAttestationReferenceValuesResponse{
				ReferenceValues: []*transport.AttestationReferenceValues{values},
			},
		},
		{
			name: "delete reference values", status: http.StatusNoContent,
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return nil, tr.DeleteAttestationReferenceValues(ctx, &transport.DeleteAttestationReferenceValuesRequest{Name: "golden"})
			},
			wantRequest: "DELETE /api/v1/attestation/reference-values/entry?name=golden",
		},
		{
			name: "appraise", status: http.StatusOK,
			response: `{"id":"r1","platform_class":"tpm","verified":true,"reference_values":"golden","manifest_id":"m1",` +
				`"launch_coverage":"since-boot","ima_measurements":{"class":"measured","entries":3},"ima_policy_exceptions":["/var/lib/"]}`,
			call: func(ctx context.Context, tr *Transport) (any, error) {
				return tr.AppraiseAttestationQuote(ctx, &transport.AppraiseAttestationQuoteRequest{
					AKCertificatePEM: []byte("pem"), Quote: []byte("quote"), Signature: []byte("sig"),
					Nonce: []byte("nonce"), PCRs: map[uint32][]byte{7: []byte("pcr")}, ReferenceValues: "golden",
				})
			},
			wantRequest: "POST /api/v1/attestation/appraise",
			wantBody: `{"ak_certificate_pem":"cGVt","quote":"cXVvdGU=","signature":"c2ln","nonce":"bm9uY2U=",` +
				`"pcrs":{"7":"cGNy"},"reference_values":"golden"}`,
			want: &transport.AttestationResult{
				ID: "r1", PlatformClass: "tpm", Verified: true, ReferenceValues: "golden", ManifestID: "m1",
				LaunchCoverage:      appraisal.LaunchCoverageSinceBoot,
				IMAMeasurements:     &appraisal.IMAMeasurements{Class: "measured", Entries: 3},
				IMAPolicyExceptions: []string{"/var/lib/"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			tr, requests := connectAppraisalHTTP3(ctx, t, tc.status, tc.response)

			got, err := tc.call(ctx, tr)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			require.Len(t, requests, 1)
			req := <-requests
			assert.Equal(t, tc.wantRequest, req.line)
			assert.Equal(t, 3, req.protoMajor)
			if tc.wantBody == "" {
				assert.Empty(t, req.body)
				return
			}
			assert.JSONEq(t, tc.wantBody, req.body)
		})
	}
}

// appraisalRequest is what the HTTP/3 server read of one request.
type appraisalRequest struct {
	line       string
	body       string
	protoMajor int
}

// connectAppraisalHTTP3 returns a transport connected to an HTTP/3 server that
// gives every request but the health probe the same answer, and the requests
// that server read.
func connectAppraisalHTTP3(ctx context.Context, t *testing.T, status int, response string) (*Transport, <-chan appraisalRequest) {
	t.Helper()
	ca := newTestCA(t)
	requests := make(chan appraisalRequest, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { writeHealthy(w) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		requests <- appraisalRequest{line: r.Method + " " + r.URL.RequestURI(), body: string(body), protoMajor: r.ProtoMajor}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
	})

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	srv := &http3.Server{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.issue(t, "server", true)}},
		Handler:   mux,
	}
	go func() { _ = srv.Serve(udpConn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = udpConn.Close()
	})

	addr, ok := udpConn.LocalAddr().(*net.UDPAddr)
	require.True(t, ok)
	cfg := transport.DefaultConfig()
	cfg.Address = fmt.Sprintf("127.0.0.1:%d", addr.Port)
	cfg.TLSEnabled = true
	cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.pool()}
	tr, err := NewWithConfig(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })
	require.NoError(t, tr.Connect(ctx))
	return tr, requests
}
