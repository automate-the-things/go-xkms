//go:build codec_json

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

package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// renewalInfoTestCert issues a leaf certificate from a throwaway CA, so the
// leaf carries an Authority Key Identifier, and stores its PEM through the
// service's certificate DAO with the given status.
func renewalInfoTestCert(t *testing.T, service *RestService, serial int64, status string, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "renewal info test CA"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{0x0a, 0x0b, 0x0c, 0x0d, byte(serial)},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "leaf.example.com"},
		DNSNames:     []string{"leaf.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	require.NotEmpty(t, leaf.AuthorityKeyId)

	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	hexSerial := leaf.SerialNumber.Text(16)
	require.NoError(t, certificateDAO.Save(context.Background(), &entities.ACMECertificate{
		Serial:    hexSerial,
		CertURL:   service.baseRESTURI + "/acme/cert/" + hexSerial,
		PEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		IssuedAt:  notBefore,
		Status:    status,
		ExpiresAt: notAfter,
	}))
	return leaf
}

// renewalInfoRouter mounts the handler the way xkmsd does: GET only, with
// the certificate identifier in the {id} route variable.
func renewalInfoRouter(service *RestService) *mux.Router {
	r := mux.NewRouter()
	r.HandleFunc("/acme/renewal-info/{id}", service.RenewalInfoHandler).Methods(http.MethodGet)
	return r
}

func TestRenewalInfoHandler(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	now := time.Now().UTC().Truncate(time.Second)
	notBefore := now.Add(-time.Hour)
	notAfter := notBefore.Add(90 * 24 * time.Hour)

	issued := renewalInfoTestCert(t, service, 0x1001, common.StatusValid, notBefore, notAfter)
	revoked := renewalInfoTestCert(t, service, 0x1002, common.StatusRevoked, notBefore, notAfter)

	certID := func(cert *x509.Certificate) string {
		id, err := common.NewCertID(cert)
		require.NoError(t, err)
		return id.String()
	}
	unknownSerial := common.CertID{AKI: issued.AuthorityKeyId, Serial: big.NewInt(0x7777)}.String()
	foreignAKI := common.CertID{AKI: []byte{0xde, 0xad, 0xbe, 0xef}, Serial: issued.SerialNumber}.String()

	type window struct {
		Start time.Time `json:"start"`
		End   time.Time `json:"end"`
	}
	type renewalInfo struct {
		SuggestedWindow window `json:"suggestedWindow"`
	}

	tests := []struct {
		name       string
		method     string
		id         string
		wantStatus int
		check      func(t *testing.T, resp *httptest.ResponseRecorder)
	}{
		{
			name:       "issued certificate",
			method:     http.MethodGet,
			id:         certID(issued),
			wantStatus: http.StatusOK,
			check: func(t *testing.T, resp *httptest.ResponseRecorder) {
				assert.Equal(t, "application/json", resp.Header().Get("Content-Type"))
				assert.NotEmpty(t, resp.Header().Get("Retry-After"))
				var info renewalInfo
				require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &info))
				w := info.SuggestedWindow
				assert.True(t, w.Start.Before(w.End), "start %s must be before end %s", w.Start, w.End)
				assert.False(t, w.Start.Before(issued.NotBefore), "start %s before NotBefore", w.Start)
				assert.False(t, w.End.After(issued.NotAfter), "end %s after NotAfter", w.End)
			},
		},
		{
			name:       "revoked certificate has an open window",
			method:     http.MethodGet,
			id:         certID(revoked),
			wantStatus: http.StatusOK,
			check: func(t *testing.T, resp *httptest.ResponseRecorder) {
				var info renewalInfo
				require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &info))
				assert.True(t, info.SuggestedWindow.Start.Before(time.Now()),
					"a revoked certificate's window must already be open, start %s", info.SuggestedWindow.Start)
				assert.True(t, info.SuggestedWindow.Start.Before(info.SuggestedWindow.End))
			},
		},
		{name: "identifier without a dot", method: http.MethodGet, id: "aYhba4dGQEHhs3uEe6CuLN4ByNQ", wantStatus: http.StatusBadRequest, check: wantMalformed},
		{name: "identifier with bad base64url", method: http.MethodGet, id: "a+b/c.AIdlQyE", wantStatus: http.StatusBadRequest, check: wantMalformed},
		{name: "identifier with an empty part", method: http.MethodGet, id: ".AIdlQyE", wantStatus: http.StatusBadRequest, check: wantMalformed},
		{name: "unknown serial", method: http.MethodGet, id: unknownSerial, wantStatus: http.StatusNotFound},
		{name: "known serial with a foreign AKI", method: http.MethodGet, id: foreignAKI, wantStatus: http.StatusNotFound},
		{name: "POST is not allowed", method: http.MethodPost, id: certID(issued), wantStatus: http.StatusMethodNotAllowed},
	}

	router := renewalInfoRouter(service)
	serve := func(method, id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/acme/renewal-info/"+id, nil)
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)
		return resp
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := serve(tt.method, tt.id)
			require.Equal(t, tt.wantStatus, resp.Code, "body: %s", resp.Body.String())
			if tt.check != nil {
				tt.check(t, resp)
			}
		})
	}

	t.Run("unknown serial and foreign AKI answer the same body", func(t *testing.T) {
		unknown := serve(http.MethodGet, unknownSerial)
		foreign := serve(http.MethodGet, foreignAKI)
		require.Equal(t, http.StatusNotFound, unknown.Code)
		require.Equal(t, http.StatusNotFound, foreign.Code)
		assert.Equal(t, unknown.Body.String(), foreign.Body.String())
		assert.Equal(t, unknown.Header().Get("Content-Type"), foreign.Header().Get("Content-Type"))
	})
}

// wantMalformed asserts an RFC 8555 problem document of type malformed.
func wantMalformed(t *testing.T, resp *httptest.ResponseRecorder) {
	t.Helper()
	assert.Equal(t, "application/problem+json", resp.Header().Get("Content-Type"))
	var problem struct {
		Type string `json:"type"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &problem))
	assert.True(t, strings.HasSuffix(problem.Type, ":malformed"), "problem type %q", problem.Type)
}
