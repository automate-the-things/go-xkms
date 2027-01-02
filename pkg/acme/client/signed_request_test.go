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

package client

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"

	testutil "github.com/jeremyhahn/go-xkms/internal/acmetestutil"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
)

// postedJWS is a flattened JWS a client posted, decoded but not verified.
type postedJWS struct {
	nonce   string
	payload map[string]any
}

// renewalDirectory is the shared test directory with what RFC 9773 adds: the
// directory object lists renewalInfo, and a renewalInfo resource answers
// info. It keeps every newOrder posted to it. The shared directory still
// checks and answers the requests, except those a hook below takes.
type renewalDirectory struct {
	*testutil.FakeACMEDirectory
	info RenewalInfo

	mu        sync.Mutex
	newOrders []postedJWS
	// staleNonce, when set, is handed out by newNonce in place of a nonce
	// the directory knows.
	staleNonce string
	// answerNewOrder, when set, answers every newOrder.
	answerNewOrder http.HandlerFunc
	// ordersList, when set, answers the account's orders list.
	ordersList http.HandlerFunc
}

func newRenewalDirectory(t *testing.T, listsRenewalInfo bool) *renewalDirectory {
	t.Helper()
	d := &renewalDirectory{FakeACMEDirectory: testutil.NewFakeACMEDirectory(t, []string{"http-01"}, nil)}
	shared := d.Config.Handler
	d.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		staleNonce, answerNewOrder, ordersList := d.staleNonce, d.answerNewOrder, d.ordersList
		d.mu.Unlock()
		switch {
		case r.URL.Path == "/directory" && listsRenewalInfo:
			recorder := httptest.NewRecorder()
			shared.ServeHTTP(recorder, r)
			var directory map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &directory); err != nil {
				t.Errorf("directory: %v", err)
			}
			directory["renewalInfo"] = d.URL + "/renewal-info"
			writeTestJSON(w, http.StatusOK, directory)
		case strings.HasPrefix(r.URL.Path, "/renewal-info/") && listsRenewalInfo:
			writeTestJSON(w, http.StatusOK, d.info)
		case r.URL.Path == "/new-nonce" && staleNonce != "":
			w.Header().Set("Replay-Nonce", staleNonce)
		case r.URL.Path == "/new-order":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read newOrder: %v", err)
			}
			d.mu.Lock()
			d.newOrders = append(d.newOrders, decodeTestJWS(t, body))
			d.mu.Unlock()
			if answerNewOrder != nil {
				answerNewOrder(w, r)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			shared.ServeHTTP(w, r)
		case strings.HasSuffix(r.URL.Path, "/orders") && ordersList != nil:
			ordersList(w, r)
		default:
			shared.ServeHTTP(w, r)
		}
	})
	return d
}

// set changes the directory's hooks while it serves.
func (d *renewalDirectory) set(change func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	change()
}

// posted returns the newOrder requests the directory received.
func (d *renewalDirectory) posted() []postedJWS {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]postedJWS(nil), d.newOrders...)
}

func writeTestJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// answerProblem answers an RFC 8555 §6.7 problem.
func answerProblem(status int, problemType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, status, map[string]any{
			"type":   "urn:ietf:params:acme:error:" + problemType,
			"detail": "refused by the test",
			"status": status,
		})
	}
}

func decodeTestJWS(t *testing.T, body []byte) postedJWS {
	t.Helper()
	var envelope struct{ Protected, Payload string }
	var header struct{ Nonce string }
	var posted postedJWS
	assert.NoError(t, json.Unmarshal(body, &envelope))
	protected, err := base64.RawURLEncoding.DecodeString(envelope.Protected)
	assert.NoError(t, err)
	assert.NoError(t, json.Unmarshal(protected, &header))
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	assert.NoError(t, err)
	assert.NoError(t, json.Unmarshal(payload, &posted.payload))
	posted.nonce = header.Nonce
	return posted
}

// certificateToReplace returns a certificate for name over key that has an
// authority key identifier, so it has an ARI certificate ID.
func certificateToReplace(t *testing.T, key *ecdsa.PrivateKey, name string) *x509.Certificate {
	t.Helper()
	return issueTestLeaf(t, key.Public(), 0x1234, name)
}

func issueTestLeaf(t *testing.T, public any, serial int64, name string) *x509.Certificate {
	t.Helper()
	caKey := renewTestKey(t)
	issuer := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "replaces test CA"},
		SubjectKeyId: []byte{0x0a, 0x0b, 0x0c, 0x0d},
		PublicKey:    caKey.Public(),
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}, issuer, public, caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestCreateOrderWithReplaces_SendsReplaces(t *testing.T) {
	d := newRenewalDirectory(t, true)
	c := createTestARIClientSimple(t, d.DirectoryURL())
	replaced := GetCertificateID(certificateToReplace(t, renewTestKey(t), "a.example"))

	order, err := c.CreateOrderWithReplaces(t.Context(), []string{"a.example", "b.example"}, replaced)
	require.NoError(t, err)

	// The directory took the order, so its signature, nonce, URL and account
	// are what a server checks.
	assert.Equal(t, []testutil.FakeIdentifier{{Type: "dns", Value: "a.example"}, {Type: "dns", Value: "b.example"}},
		d.OrderedIdentifiers())
	posted := d.posted()
	require.Len(t, posted, 1)
	assert.Equal(t, replaced, posted[0].payload["replaces"])

	assert.Equal(t, d.URL+"/order/1", order.URI)
	assert.Equal(t, acme.StatusPending, order.Status)
	assert.Equal(t, []string{d.URL + "/authz/1"}, order.AuthzURLs)
	assert.Equal(t, d.URL+"/finalize/1", order.FinalizeURL)
	assert.Equal(t, []acme.AuthzID{{Type: "dns", Value: "a.example"}, {Type: "dns", Value: "b.example"}}, order.Identifiers)
	assert.False(t, order.Expires.IsZero())
}

func TestCreateOrderWithReplaces_NoRenewalInfoIsAnOrdinaryOrder(t *testing.T) {
	d := newRenewalDirectory(t, false)
	c := createTestARIClientSimple(t, d.DirectoryURL())

	order, err := c.CreateOrderWithReplaces(t.Context(), []string{"a.example"}, "YWtp.c2VyaWFs")
	require.NoError(t, err)
	assert.Equal(t, d.URL+"/order/1", order.URI)

	posted := d.posted()
	require.Len(t, posted, 1)
	assert.NotContains(t, posted[0].payload, "replaces")
}

func TestCreateOrderWithReplaces_AlreadyReplaced(t *testing.T) {
	d := newRenewalDirectory(t, true)
	d.set(func() { d.answerNewOrder = answerProblem(http.StatusConflict, common.ErrTypeAlreadyReplaced) })
	c := createTestARIClientSimple(t, d.DirectoryURL())

	order, err := c.CreateOrderWithReplaces(t.Context(), []string{"a.example"}, "YWtp.c2VyaWFs")
	assert.Nil(t, order)
	require.ErrorIs(t, err, ErrAlreadyReplaced)
	var problem *ACMEError
	require.ErrorAs(t, err, &problem)
	assert.Equal(t, http.StatusConflict, problem.Status)
	assert.Len(t, d.posted(), 1, "a refused order must not be sent again without replaces")
}

// TestCreateOrderWithReplaces_RefusedAnswers: an answer that is no order is
// an error, and only alreadyReplaced is ErrAlreadyReplaced.
func TestCreateOrderWithReplaces_RefusedAnswers(t *testing.T) {
	cases := []struct {
		name   string
		answer http.HandlerFunc
		want   string
	}{
		{"another problem", answerProblem(http.StatusBadRequest, "malformed"), "refused by the test"},
		{"no Location", func(w http.ResponseWriter, _ *http.Request) {
			writeTestJSON(w, http.StatusCreated, map[string]string{"status": "pending"})
		}, "no Location"},
		{"not created", func(w http.ResponseWriter, _ *http.Request) {
			writeTestJSON(w, http.StatusOK, map[string]string{"status": "pending"})
		}, "unexpected status 200"},
		{"no JSON", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://acme.example/order/1")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "{")
		}, "newOrder answer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newRenewalDirectory(t, true)
			d.set(func() { d.answerNewOrder = tc.answer })
			c := createTestARIClientSimple(t, d.DirectoryURL())

			order, err := c.CreateOrderWithReplaces(t.Context(), []string{"a.example"}, "YWtp.c2VyaWFs")
			assert.Nil(t, order)
			require.ErrorContains(t, err, tc.want)
			assert.NotErrorIs(t, err, ErrAlreadyReplaced)
		})
	}
}

func TestSignedRequest_BadNonceIsTriedAgain(t *testing.T) {
	t.Run("the refusal's nonce is used", func(t *testing.T) {
		d := newRenewalDirectory(t, true)
		c := createTestARIClientSimple(t, d.DirectoryURL())
		require.NoError(t, c.ensureAccountRegistered(t.Context()))
		d.set(func() { d.staleNonce = "c3RhbGU" })

		_, err := c.CreateOrderWithReplaces(t.Context(), []string{"a.example"}, "YWtp.c2VyaWFs")
		require.NoError(t, err)
		posted := d.posted()
		require.Len(t, posted, 2)
		assert.Equal(t, "c3RhbGU", posted[0].nonce)
		assert.NotEqual(t, "c3RhbGU", posted[1].nonce)
		assert.Equal(t, posted[0].payload, posted[1].payload)
	})

	t.Run("a second refusal is the answer", func(t *testing.T) {
		d := newRenewalDirectory(t, true)
		d.set(func() { d.answerNewOrder = answerProblem(http.StatusBadRequest, "badNonce") })
		c := createTestARIClientSimple(t, d.DirectoryURL())

		_, err := c.CreateOrderWithReplaces(t.Context(), []string{"a.example"}, "YWtp.c2VyaWFs")
		var problem *ACMEError
		require.ErrorAs(t, err, &problem)
		assert.Equal(t, ErrTypeBadNonce, problem.Type)
		assert.Len(t, d.posted(), 2)
	})
}

func TestListOrders_IsSigned(t *testing.T) {
	d := newRenewalDirectory(t, false)
	c := createTestARIClientSimple(t, d.DirectoryURL())
	want := []string{d.URL + "/order/1", d.URL + "/order/2"}
	requests := 0
	d.set(func() {
		d.ordersList = func(w http.ResponseWriter, r *http.Request) {
			requests++
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "application/jose+json", r.Header.Get("Content-Type"))
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			var envelope map[string]any
			assert.NoError(t, json.Unmarshal(body, &envelope))
			assert.Equal(t, "", envelope["payload"], "a POST-as-GET has an empty payload member")

			jws, err := jose.ParseSigned(string(body), []jose.SignatureAlgorithm{jose.ES256})
			if !assert.NoError(t, err) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, err = jws.Verify(c.accountSigner.Public())
			assert.NoError(t, err, "the account key signs the request")
			header := jws.Signatures[0].Protected
			assert.Equal(t, d.URL+"/account/1", header.KeyID)
			assert.Equal(t, d.URL+r.URL.Path, header.ExtraHeaders["url"])
			assert.NotEmpty(t, header.Nonce)
			writeTestJSON(w, http.StatusOK, ordersListResponse{Orders: want})
		}
	})
	require.NoError(t, c.ensureAccountRegistered(t.Context()))

	orders, err := c.ListOrders(t.Context())
	require.NoError(t, err)
	assert.Equal(t, want, orders)
	assert.Equal(t, 1, requests)
}

func TestRenewCertificate_UsesReplaces(t *testing.T) {
	key := renewTestKey(t)
	oldCert := certificateToReplace(t, key, "a.example")
	request := &CertificateRequest{
		AuthzType:      "dns",
		AuthzValue:     "a.example",
		ChallengeType:  "http-01",
		CSR:            renewTestCSR(t, key, "a.example"),
		ChallengeSetup: func(_, _, _ string) error { return nil },
	}

	t.Run("a renewal names the old certificate", func(t *testing.T) {
		d := newRenewalDirectory(t, true)
		issued := issueTestLeaf(t, key.Public(), 0x5678, "a.example")
		d.SetCertsFromCSR(func([]byte) ([][]byte, error) { return [][]byte{issued.Raw}, nil })
		c := createTestARIClientSimple(t, d.DirectoryURL())

		renewed, err := c.RenewCertificate(t.Context(), oldCert, request)
		require.NoError(t, err)
		assert.True(t, issued.Equal(renewed))
		posted := d.posted()
		require.Len(t, posted, 1)
		assert.Equal(t, GetCertificateID(oldCert), posted[0].payload["replaces"])

		// A first request for the same name replaces nothing.
		_, err = c.RequestCertificate(t.Context(), request)
		require.NoError(t, err)
		posted = d.posted()
		require.Len(t, posted, 2)
		assert.NotContains(t, posted[1].payload, "replaces")
	})

	t.Run("a replaced certificate is not renewed", func(t *testing.T) {
		d := newRenewalDirectory(t, true)
		d.set(func() { d.answerNewOrder = answerProblem(http.StatusConflict, common.ErrTypeAlreadyReplaced) })
		c := createTestARIClientSimple(t, d.DirectoryURL())

		renewed, err := c.RenewCertificate(t.Context(), oldCert, request)
		assert.Nil(t, renewed)
		require.ErrorIs(t, err, ErrAlreadyReplaced)
		assert.Len(t, d.posted(), 1)
	})
}

func TestShouldRenewAt_UsesARIWindow(t *testing.T) {
	cert := certificateToReplace(t, renewTestKey(t), "a.example")
	start := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)

	d := newRenewalDirectory(t, true)
	end := start.Add(3 * time.Hour)
	d.info.SuggestedWindow.Start, d.info.SuggestedWindow.End = start, end
	at, err := createTestARIClientSimple(t, d.DirectoryURL()).ShouldRenewAt(t.Context(), cert, 0)
	require.NoError(t, err)
	assert.False(t, at.Before(start), "%s is before the window", at)
	assert.False(t, at.After(end), "%s is after the window", at)

	// Without renewalInfo the certificate's own validity decides.
	without := newRenewalDirectory(t, false)
	at, err = createTestARIClientSimple(t, without.DirectoryURL()).ShouldRenewAt(t.Context(), cert, 0)
	require.NoError(t, err)
	assert.Equal(t, ComputeRenewalTime(cert, 0.3), at)
}
