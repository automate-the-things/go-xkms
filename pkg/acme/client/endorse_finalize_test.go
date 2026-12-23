package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/acmetestutil"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// endorseFakeServer is a fake ACME directory offering endorse-01 that
// records the requests the client sends it.
type endorseFakeServer struct {
	*testutil.FakeACMEDirectory

	mu        sync.Mutex
	newOrders int
	finalize  []byte
}

func newEndorseFakeServer(t *testing.T) *endorseFakeServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "device-ek"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	s := &endorseFakeServer{
		FakeACMEDirectory: testutil.NewFakeACMEDirectory(t, []string{string(ChallengeTypeEndorse01)}, [][]byte{der}),
	}
	inner := s.Config.Handler
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/new-order":
			s.mu.Lock()
			s.newOrders++
			s.mu.Unlock()
		case "/finalize/1":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s.mu.Lock()
			s.finalize = body
			s.mu.Unlock()
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		inner.ServeHTTP(w, r)
	})
	return s
}

func (s *endorseFakeServer) recorded() (int, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.newOrders, s.finalize
}

func endorseTestEK(t *testing.T) crypto.PublicKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &key.PublicKey
}

func endorseTestRequest(t *testing.T, ek crypto.PublicKey) string {
	t.Helper()
	req, err := endorsement.NewRequest(ek, net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01}, rand.Reader)
	require.NoError(t, err)
	encoded, err := req.Encode()
	require.NoError(t, err)
	return encoded
}

func endorseTestConfig(ek crypto.PublicKey, request string) *EnrollmentConfig {
	return &EnrollmentConfig{
		Challenge:          string(ChallengeTypeEndorse01),
		IPAddress:          "127.0.0.1",
		TPMModule:          &mockTPM{ekFunc: func() crypto.PublicKey { return ek }},
		CommonName:         "device",
		EndorsementRequest: request,
		Timeout:            30 * time.Second,
	}
}

// The endorse-01 finalize carries the endorsement request the admin approved
// beside the CSR, in a JWS signed by the account key under its key ID.
func TestRequestEndorsementKeyCertificate_SendsTheEndorsementRequest(t *testing.T) {
	server := newEndorseFakeServer(t)
	client := createTestARIClientSimple(t, server.DirectoryURL())
	ek := endorseTestEK(t)
	request := endorseTestRequest(t, ek)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cert, err := client.RequestEndorsementKeyCertificate(ctx, endorseTestConfig(ek, request))
	require.NoError(t, err)
	require.NotNil(t, cert)

	_, body := server.recorded()
	require.NotEmpty(t, body, "finalize was not posted")
	jws, err := jose.ParseSignedJSON(string(body), []jose.SignatureAlgorithm{jose.ES256})
	require.NoError(t, err)
	require.Len(t, jws.Signatures, 1)
	protected := jws.Signatures[0].Protected
	assert.NotEmpty(t, protected.KeyID, "finalize must be signed under the account's key ID")
	assert.Nil(t, protected.JSONWebKey, "finalize must not embed the account key")
	assert.Equal(t, server.URL+"/finalize/1", protected.ExtraHeaders["url"])
	assert.NotEmpty(t, protected.Nonce)

	payload, err := jws.Verify(client.accountSigner.Public())
	require.NoError(t, err, "finalize must be signed by the account key")
	var got struct {
		CSR                string `json:"csr"`
		EndorsementRequest string `json:"endorsementRequest"`
	}
	require.NoError(t, json.Unmarshal(payload, &got))
	assert.Equal(t, request, got.EndorsementRequest)
	csrDER, err := base64.RawURLEncoding.DecodeString(got.CSR)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)
	assert.Equal(t, "device-ek", csr.Subject.CommonName)
}

// Without an endorsement request, finalize sends only the CSR, as a host
// that keeps no endorsement approvals expects.
func TestRequestEndorsementKeyCertificate_WithoutRequestSendsOnlyTheCSR(t *testing.T) {
	server := newEndorseFakeServer(t)
	client := createTestARIClientSimple(t, server.DirectoryURL())

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := client.RequestEndorsementKeyCertificate(ctx, endorseTestConfig(endorseTestEK(t), ""))
	require.NoError(t, err)

	_, body := server.recorded()
	var jws struct {
		Payload string `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(body, &jws))
	payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(payload, &got))
	assert.Contains(t, got, "csr")
	assert.NotContains(t, got, "endorsementRequest")
}

// A request that does not parse, or one for another EK than the TPM's, is
// refused before an order is opened.
func TestRequestEndorsementKeyCertificate_RefusesARequestForAnotherEK(t *testing.T) {
	ek := endorseTestEK(t)
	tests := []struct {
		name    string
		request string
		target  error
	}{
		{name: "another EK", request: endorseTestRequest(t, endorseTestEK(t)), target: ErrEndorsementRequestEK},
		{name: "unparseable", request: "not-a-request"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := newEndorseFakeServer(t)
			client := createTestARIClientSimple(t, server.DirectoryURL())

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cert, err := client.RequestEndorsementKeyCertificate(ctx, endorseTestConfig(ek, tt.request))
			require.Error(t, err)
			assert.Nil(t, cert)
			var caErr *caerrors.TrustedCAError
			require.ErrorAs(t, err, &caErr)
			assert.Equal(t, caerrors.Malformed, caErr.Type)
			if tt.target != nil {
				assert.ErrorIs(t, err, tt.target)
			}
			orders, body := server.recorded()
			assert.Zero(t, orders, "no order may be opened")
			assert.Empty(t, body)
		})
	}
}
