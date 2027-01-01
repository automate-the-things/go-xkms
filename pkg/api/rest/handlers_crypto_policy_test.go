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

package rest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// serveCryptoPolicy sends method path with body as a caller of tenant through
// every crypto-policy route of the route table, over svc.
func serveCryptoPolicy(t *testing.T, svc *xkms.XKMSService, tenant, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	server := &Server{cryptoPolicyHandlers: NewCryptoPolicyHandlers(svc)}
	r := chi.NewRouter()
	identity := &auth.Identity{Subject: "admin@" + tenant, TenantID: tenant, Roles: []string{"admin"}}
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithIdentity(req.Context(), identity)))
		})
	})
	routes := 0
	for _, spec := range Routes() {
		if spec.Resource == auth.ResourceCryptoPolicy {
			r.Method(spec.Method, spec.Pattern, spec.Handler(server))
			routes++
		}
	}
	require.Equal(t, 2, routes, "crypto-policy routes")
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, reader))
	return w
}

// newCryptoPolicyRESTService returns a service over an in-memory policy store.
func newCryptoPolicyRESTService(t *testing.T) *xkms.XKMSService {
	t.Helper()
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc := &xkms.XKMSService{}
	svc.SetCryptoPolicyStore(store)
	svc.SetAuditLogger(audittest.Discard{})
	return svc
}

// cryptoPolicyBody returns a set request body allowing digests for the
// measurement-log digest use.
func cryptoPolicyBody(t *testing.T, scope string, revision uint64, digests ...string) string {
	t.Helper()
	body, err := json.Marshal(transport.CryptoPolicySetRequest{
		Scope:    scope,
		Revision: revision,
		Policy: &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{
			{Use: "measurement-log-digest", Allowed: digests},
		}},
	})
	require.NoError(t, err)
	return string(body)
}

// TestCryptoPolicyREST_RoundTrip proves the routes write and read back both
// policies.
func TestCryptoPolicyREST_RoundTrip(t *testing.T) {
	svc := newCryptoPolicyRESTService(t)
	sys := qrdbsdk.SystemTenantID

	w := serveCryptoPolicy(t, svc, sys, http.MethodPut, "/api/v1/crypto-policy",
		cryptoPolicyBody(t, transport.CryptoPolicyScopeOperator, 0, "SHA-384", "SHA-512"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = serveCryptoPolicy(t, svc, "acme", http.MethodPut, "/api/v1/crypto-policy",
		cryptoPolicyBody(t, transport.CryptoPolicyScopeTenant, 0, "SHA-512"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = serveCryptoPolicy(t, svc, "acme", http.MethodGet, "/api/v1/crypto-policy?scope=tenant", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got transport.CryptoPolicy
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Equal(t, uint64(1), got.Revision)
	require.NotNil(t, got.Policy)
	require.Len(t, got.Policy.Uses, 1)
	assert.Equal(t, []string{"SHA-512"}, got.Policy.Uses[0].Allowed)

	w = serveCryptoPolicy(t, svc, "acme", http.MethodGet, "/api/v1/crypto-policy?scope=operator", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Equal(t, transport.CryptoPolicyScopeOperator, got.Scope)
	assert.Equal(t, []string{"SHA-384", "SHA-512"}, got.Policy.Uses[0].Allowed)
}

// TestCryptoPolicyREST_RoundTripsEveryField proves the routes store and
// return every field of a policy unchanged.
func TestCryptoPolicyREST_RoundTripsEveryField(t *testing.T) {
	svc := newCryptoPolicyRESTService(t)
	sys := qrdbsdk.SystemTenantID
	req := transport.CryptoPolicySetRequest{
		Scope: transport.CryptoPolicyScopeOperator,
		Policy: &transport.CryptoPolicyDocument{DefaultClass: "hybrid", Uses: []transport.CryptoPolicyUse{{
			Use: "key-service-signature", Allowed: []string{"ECDSA-SHA384", "ECDSA-SHA256"}, MinStrength: 128,
			MinRSAModulus: 3072, MinHashOutput: 256, RequiredClass: "classical", Class: "classical", Default: "ECDSA-SHA384",
			Retired: []transport.CryptoPolicyRetirement{{Name: "ECDSA-SHA256", VerifyUntil: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}},
		}}},
	}
	body, err := json.Marshal(req)
	require.NoError(t, err)
	want := transport.CryptoPolicy{Scope: req.Scope, Revision: 1, Policy: req.Policy}

	for _, call := range []struct{ method, path, body string }{
		{http.MethodPut, "/api/v1/crypto-policy", string(body)},
		{http.MethodGet, "/api/v1/crypto-policy?scope=operator", ""},
	} {
		w := serveCryptoPolicy(t, svc, sys, call.method, call.path, call.body)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var got transport.CryptoPolicy
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
		assert.Equal(t, want, got, call.method)
	}
}

// TestCryptoPolicyREST_RefusesUnknownFields proves a misspelled field is
// refused before the stored revision changes, not dropped into an empty,
// unrestricted allow-list.
func TestCryptoPolicyREST_RefusesUnknownFields(t *testing.T) {
	svc := newCryptoPolicyRESTService(t)
	sys := qrdbsdk.SystemTenantID
	body := `{"scope":"operator","revision":0,"policy":{"uses":[{"use":"key-service-signature","not_a_field":["Ed25519"]}]}}`
	w := serveCryptoPolicy(t, svc, sys, http.MethodPut, "/api/v1/crypto-policy", body)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	w = serveCryptoPolicy(t, svc, sys, http.MethodGet, "/api/v1/crypto-policy?scope=operator", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got transport.CryptoPolicy
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Zero(t, got.Revision, "the refused write stored nothing")
}

// TestCryptoPolicyREST_RefusesTrailingData proves a body that is not exactly
// one document (a second document, or trailing bytes) is refused before the
// stored revision changes.
func TestCryptoPolicyREST_RefusesTrailingData(t *testing.T) {
	svc := newCryptoPolicyRESTService(t)
	sys := qrdbsdk.SystemTenantID
	one := cryptoPolicyBody(t, transport.CryptoPolicyScopeOperator, 0, "SHA-512")
	for _, body := range []string{one + one, one + "garbage", one + "}"} {
		w := serveCryptoPolicy(t, svc, sys, http.MethodPut, "/api/v1/crypto-policy", body)
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	}

	w := serveCryptoPolicy(t, svc, sys, http.MethodGet, "/api/v1/crypto-policy?scope=operator", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got transport.CryptoPolicy
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Zero(t, got.Revision, "the refused write stored nothing")
}

// TestCryptoPolicyREST_MapsErrors proves each refusal reaches the wire with
// the status its class maps to.
func TestCryptoPolicyREST_MapsErrors(t *testing.T) {
	svc := newCryptoPolicyRESTService(t)
	sys := qrdbsdk.SystemTenantID
	w := serveCryptoPolicy(t, svc, sys, http.MethodPut, "/api/v1/crypto-policy",
		cryptoPolicyBody(t, transport.CryptoPolicyScopeOperator, 0, "SHA-384"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	tests := []struct {
		name, tenant, method, path, body string
		status                           int
	}{
		{"wider tenant", "acme", http.MethodPut, "/api/v1/crypto-policy", cryptoPolicyBody(t, transport.CryptoPolicyScopeTenant, 0, "SHA-256"), http.StatusBadRequest},
		{"tenant writes operator", "acme", http.MethodPut, "/api/v1/crypto-policy", cryptoPolicyBody(t, transport.CryptoPolicyScopeOperator, 1, "SHA-384"), http.StatusNotFound},
		{"stale revision", sys, http.MethodPut, "/api/v1/crypto-policy", cryptoPolicyBody(t, transport.CryptoPolicyScopeOperator, 0, "SHA-384"), http.StatusConflict},
		{"unknown scope", sys, http.MethodGet, "/api/v1/crypto-policy?scope=bogus", "", http.StatusBadRequest},
		{"unknown name", sys, http.MethodPut, "/api/v1/crypto-policy", cryptoPolicyBody(t, transport.CryptoPolicyScopeOperator, 1, "MD5"), http.StatusBadRequest},
		{"malformed body", sys, http.MethodPut, "/api/v1/crypto-policy", "{", http.StatusBadRequest},
		{"unknown field", sys, http.MethodPut, "/api/v1/crypto-policy", `{"scope":"operator","revision":1,"policy":{"uses":[{"use":"measurement-log-digest","allowed":["SHA-512"]}]},"admin":true}`, http.StatusBadRequest},
		{"unknown use field", sys, http.MethodPut, "/api/v1/crypto-policy", `{"scope":"operator","revision":1,"policy":{"uses":[{"use":"measurement-log-digest","allowed":["SHA-512"],"max_strength":1}]}}`, http.StatusBadRequest},
		{"trailing data", sys, http.MethodPut, "/api/v1/crypto-policy", cryptoPolicyBody(t, transport.CryptoPolicyScopeOperator, 1, "SHA-512") + `{}`, http.StatusBadRequest},
		{"negative min strength", sys, http.MethodPut, "/api/v1/crypto-policy", `{"scope":"operator","revision":1,"policy":{"uses":[{"use":"measurement-log-digest","min_strength":-1}]}}`, http.StatusBadRequest},
		{"min strength above int32", sys, http.MethodPut, "/api/v1/crypto-policy", `{"scope":"operator","revision":1,"policy":{"uses":[{"use":"measurement-log-digest","min_strength":2147483648}]}}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := serveCryptoPolicy(t, svc, tt.tenant, tt.method, tt.path, tt.body)
			assert.Equal(t, tt.status, w.Code, w.Body.String())
		})
	}
}

// TestCryptoPolicyREST_RefusalsLeaveThePolicy proves a refused write, of an
// out-of-range strength or a body with a field the API does not name,
// leaves the stored operator policy and its revision as they were.
func TestCryptoPolicyREST_RefusalsLeaveThePolicy(t *testing.T) {
	svc := newCryptoPolicyRESTService(t)
	sys := qrdbsdk.SystemTenantID
	w := serveCryptoPolicy(t, svc, sys, http.MethodPut, "/api/v1/crypto-policy",
		cryptoPolicyBody(t, transport.CryptoPolicyScopeOperator, 0, "SHA-384"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	for _, body := range []string{
		`{"scope":"operator","revision":1,"policy":{"uses":[{"use":"measurement-log-digest","min_strength":2147483648}]}}`,
		`{"scope":"operator","revision":1,"policy":{"uses":[]},"extra":1}`,
	} {
		w = serveCryptoPolicy(t, svc, sys, http.MethodPut, "/api/v1/crypto-policy", body)
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	}

	w = serveCryptoPolicy(t, svc, sys, http.MethodGet, "/api/v1/crypto-policy?scope=operator", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got transport.CryptoPolicy
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Equal(t, uint64(1), got.Revision)
	require.NotNil(t, got.Policy)
	require.Len(t, got.Policy.Uses, 1)
	assert.Equal(t, []string{"SHA-384"}, got.Policy.Uses[0].Allowed)
	assert.Zero(t, got.Policy.Uses[0].MinStrength)
}

// TestCryptoPolicyREST_SetRouteHasABodyLimit proves the write route is
// registered with a finite body limit (BodyLimitMiddleware), so a large
// body is refused before the handler decodes it.
func TestCryptoPolicyREST_SetRouteHasABodyLimit(t *testing.T) {
	for _, spec := range Routes() {
		if spec.Resource == auth.ResourceCryptoPolicy && spec.Method == http.MethodPut {
			assert.Equal(t, DefaultMaxBodyBytes, spec.bodyLimit())
			return
		}
	}
	t.Fatal("no crypto-policy write route")
}

// TestCryptoPolicyREST_NotConfigured proves an unwired store answers 503.
func TestCryptoPolicyREST_NotConfigured(t *testing.T) {
	w := serveCryptoPolicy(t, &xkms.XKMSService{}, qrdbsdk.SystemTenantID, http.MethodGet, "/api/v1/crypto-policy?scope=operator", "")
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
}
