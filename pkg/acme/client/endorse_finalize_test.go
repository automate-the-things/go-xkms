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
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/acmetestutil"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// endorseFakeServer is a fake ACME directory offering endorse-01 that
// records the requests the client sends it.
type endorseFakeServer struct {
	*testutil.FakeACMEDirectory

	mu        sync.Mutex
	newOrders int
	finalize  []byte
	// activationKeys are the begin steps of EK credential activation,
	// completions the complete steps' payloads.
	activationKeys []string
	completions    []map[string]string
}

// endorseFakeChallengeID and endorseFakeSecret are the fake server's EK
// credential challenge: a TPM answering it returns endorseFakeSecret.
const (
	endorseFakeChallengeID = "ek-challenge-1"
	endorseFakeSecret      = "activated-secret"
)

// jwsPayload decodes the payload of a flattened JWS body.
func jwsPayload(body []byte) map[string]string {
	var jws struct {
		Payload string `json:"payload"`
	}
	got := map[string]string{}
	if json.Unmarshal(body, &jws) != nil {
		return got
	}
	payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return got
	}
	_ = json.Unmarshal(payload, &got)
	return got
}

// activatingTPM is a mock TPM that answers the fake server's EK credential
// challenge, recording the activation key it sent.
type activatingTPM struct {
	*mockTPM
	activationKey []byte
}

func (a *activatingTPM) AnswerEKActivation(begin func([]byte) (*tpm2.CredentialChallenge, error)) ([]byte, error) {
	challenge, err := begin(a.activationKey)
	if err != nil {
		return nil, err
	}
	if string(challenge.CredentialBlob) != "blob" || string(challenge.EncryptedSecret) != "seed" {
		return nil, errors.New("unexpected credential challenge")
	}
	return []byte(endorseFakeSecret), nil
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
		default:
			if !strings.HasPrefix(r.URL.Path, "/challenge/") {
				break
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			payload := jwsPayload(body)
			if key := payload["activationKey"]; key != "" {
				s.mu.Lock()
				s.activationKeys = append(s.activationKeys, key)
				s.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"type":   string(ChallengeTypeEndorse01),
					"status": "pending",
					"ekActivation": map[string]string{
						"challengeId":     endorseFakeChallengeID,
						"credentialBlob":  base64.RawURLEncoding.EncodeToString([]byte("blob")),
						"encryptedSecret": base64.RawURLEncoding.EncodeToString([]byte("seed")),
					},
				})
				return
			}
			if len(payload) > 0 {
				s.mu.Lock()
				s.completions = append(s.completions, payload)
				s.mu.Unlock()
			}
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
		TPMModule:          &activatingTPM{mockTPM: &mockTPM{ekFunc: func() crypto.PublicKey { return ek }}, activationKey: []byte("activation-key-public")},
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

// endorse-01 proves EK possession before finalize (#2875): the client sends
// the TPM's activation key, answers the credential challenge the server
// returns, and accepts the challenge with the challengeId and the secret.
func TestRequestEndorsementKeyCertificate_RunsEKCredentialActivation(t *testing.T) {
	server := newEndorseFakeServer(t)
	client := createTestARIClientSimple(t, server.DirectoryURL())

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := client.RequestEndorsementKeyCertificate(ctx, endorseTestConfig(endorseTestEK(t), ""))
	require.NoError(t, err)

	server.mu.Lock()
	defer server.mu.Unlock()
	require.Equal(t, []string{base64.RawURLEncoding.EncodeToString([]byte("activation-key-public"))}, server.activationKeys)
	require.Len(t, server.completions, 1)
	assert.Equal(t, endorseFakeChallengeID, server.completions[0]["challengeId"])
	assert.Equal(t, base64.RawURLEncoding.EncodeToString([]byte(endorseFakeSecret)), server.completions[0]["secret"])
}

// A TPM module that cannot answer an EK credential challenge is refused
// before the challenge is answered: the CA would issue nothing without one.
func TestRequestEndorsementKeyCertificate_RefusesATPMWithoutActivation(t *testing.T) {
	server := newEndorseFakeServer(t)
	client := createTestARIClientSimple(t, server.DirectoryURL())
	ek := endorseTestEK(t)
	config := endorseTestConfig(ek, "")
	config.TPMModule = &mockTPM{ekFunc: func() crypto.PublicKey { return ek }}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cert, err := client.RequestEndorsementKeyCertificate(ctx, config)
	require.ErrorIs(t, err, ErrEKActivationUnsupported)
	assert.Nil(t, cert)
	server.mu.Lock()
	defer server.mu.Unlock()
	assert.Empty(t, server.activationKeys)
	assert.Empty(t, server.completions)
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
