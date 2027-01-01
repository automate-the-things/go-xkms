//go:build integration

// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package endorse01

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	evidence01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/endorse-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/handlers"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/test/integration/challenges"
	"github.com/jeremyhahn/go-xkms/test/mocks"
)

// The orders below run against an ACME server in this process: a server built
// for operators has no test evidence format, and must not have one.

const (
	orderTestFormat   format.Name = "test-hardware"
	orderTestTenant               = "tenant-orders"
	orderTestDevice               = "device-0001"
	orderActivationID             = "ek-activation-order"
	orderSecret                   = "the-activated-secret"
)

// orderEvidence is the test format's evidence: a device certificate under a
// hardware root, and that device key's signature over the challenge nonce.
type orderEvidence struct {
	Cert      []byte `json:"cert"`
	Signature []byte `json:"sig"`
}

func verifyOrderEvidence(_ context.Context, ev format.Evidence) (*format.Result, error) {
	body, ok := ev.Body.(format.HardwareRoot)
	if !ok {
		return nil, errors.New("test-hardware: not a hardware-root body")
	}
	var in orderEvidence
	if err := json.Unmarshal(body.Payload, &in); err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(in.Cert)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	for _, anchor := range body.Anchors {
		roots.AddCert(anchor)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	digest := sha256.Sum256(ev.Nonce)
	if !ok || !ecdsa.VerifyASN1(pub, digest[:], in.Signature) {
		return nil, errors.New("test-hardware: nonce signature does not verify")
	}
	return &format.Result{Detail: format.HardwareRoot{Device: cert.Subject.CommonName}}, nil
}

// orderSuite is the server, the hardware root it trusts and one account whose
// binding names orderTestDevice and the endorsement key identifier.
type orderSuite struct {
	client     *http.Client
	url        string
	accountKey *ecdsa.PrivateKey
	accountURL string
	identifier string
	rootCert   *x509.Certificate
	rootKey    *ecdsa.PrivateKey
}

func newOrderSuite(t *testing.T, waived bool) *orderSuite {
	t.Helper()
	ctx := context.Background()
	s := &orderSuite{}
	s.rootCert, s.rootKey = newOrderRoot(t)

	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	factory, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)
	tenants, err := factory.TenantDAO()
	require.NoError(t, err)
	require.NoError(t, tenants.Save(ctx, &entities.Tenant{
		ID: orderTestTenant, Name: orderTestTenant,
		Settings: &entities.TenantSettings{WaiveEndorseEvidence: waived},
	}))

	ek, err := newOrderEK()
	require.NoError(t, err)
	s.identifier = base64.RawURLEncoding.EncodeToString(ek)
	ekHash := sha256.Sum256(ek)
	macKey := make([]byte, 32)
	_, err = rand.Read(macKey)
	require.NoError(t, err)
	kid := entities.TenantBindingKeyID(orderTestTenant, "order-binding")
	tenantFactory, err := factory.ForTenant(orderTestTenant)
	require.NoError(t, err)
	bindings, err := tenantFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)
	require.NoError(t, bindings.Save(ctx, &entities.ExternalAccountBinding{
		ID: kid, TenantID: orderTestTenant, Purpose: entities.EABPurposeEndorse01,
		Status: entities.EABStatusActive, CreatedAt: time.Now(),
		MACKey: base64.RawURLEncoding.EncodeToString(macKey), MACAlgorithm: "HS256",
		DeviceInfo: &entities.EABDeviceInfo{EKPublicKeyHash: hex.EncodeToString(ekHash[:]), HardwareID: orderTestDevice},
	}))

	roots, err := truststore.NewBackendStore(xkmsstorage.NewMemory(), "trust/")
	require.NoError(t, err)
	require.NoError(t, roots.AddCertificateWithOptions(s.rootCert, &truststore.AddCertificateOptions{Purpose: truststore.PurposeHardwareRoot}))
	formats := format.NewRegistry()
	require.NoError(t, formats.Register(format.Entry{
		Name: orderTestFormat, Class: "test",
		RootPurposes: []string{string(truststore.PurposeHardwareRoot)},
		Claims:       map[string]claims.Class{"ak_certificate_pem": claims.ClassEndorsed},
		Verifier:     format.VerifierFunc(verifyOrderEvidence),
	}))

	// The CA stands in for EK credential activation, which needs a TPM; its
	// own tests cover it.
	issuer := &mocks.MockCertificateAuthority{}
	issuer.On("BeginEKActivation", orderTestTenant, mock.Anything, mock.Anything).Return(&ca.EKActivationChallenge{
		ChallengeID: orderActivationID, CredentialBlob: []byte("blob"), EncryptedSecret: []byte("secret"),
		ExpiresAt: time.Now().Add(time.Minute),
	}, nil)
	issuer.On("CompleteEKActivation", orderActivationID, []byte(orderSecret), orderTestTenant).Return("activation-token", nil)

	router := mux.NewRouter()
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	service, err := handlers.NewRestService(&handlers.Params{
		BaseRESTURI:        server.URL,
		CA:                 issuer,
		CAAIdentities:      []string{"acme.test.example.com"},
		ChallengeMap:       map[string]common.ChallengeVerifierFunc{},
		AttestingVerifiers: map[string]common.AttestingVerifier{common.ChallengeTypeEndorse01: handlers.NewEndorseVerifier()},
		EndorseEvidence:    &handlers.EndorseEvidence{Formats: formats, Roots: roots},
		StorageFactory:     factory,
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	require.NoError(t, err)
	router.HandleFunc("/acme/new-nonce", service.NewNonceHandler)
	router.HandleFunc("/acme/new-account", service.NewAccountHandler)
	router.HandleFunc("/acme/new-order", service.NewOrderHandler)
	router.HandleFunc("/acme/order/{id:[0-9]+}", service.OrderHandler)
	router.HandleFunc("/acme/authz/{id:[0-9]+}", service.AuthorizationHandler)
	router.HandleFunc("/acme/challenge/{id:[0-9]+}", service.ChallengeHandler)

	s.client, s.url = server.Client(), server.URL
	s.accountKey, err = challenges.GenerateAccountKey()
	require.NoError(t, err)
	s.accountURL, err = challenges.CreateBoundAccount(s.client, s.url, s.accountKey, []string{"mailto:endorse@example.com"}, kid, macKey)
	require.NoError(t, err)
	return s
}

func newOrderRoot(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test hardware root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

// evidence is what device answers nonce with, for the suite's endorsement key.
func (s *orderSuite) evidence(t *testing.T, device, nonce string) *evidence01.Evidence {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: device},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, s.rootCert, key.Public(), s.rootKey)
	require.NoError(t, err)
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	require.NoError(t, err)
	digest := sha256.Sum256(raw)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	payload, err := json.Marshal(orderEvidence{Cert: der, Signature: signature})
	require.NoError(t, err)
	return &evidence01.Evidence{
		Format: string(orderTestFormat), Evidence: base64.RawURLEncoding.EncodeToString(payload), Key: s.identifier,
	}
}

// post sends payload to url as the account and returns the answer.
func (s *orderSuite) post(t *testing.T, url string, payload any) (int, []byte) {
	t.Helper()
	nonce, err := challenges.FetchNonce(s.client, s.url)
	require.NoError(t, err)
	resp, err := challenges.SendJWSRequest(s.client, url, payload, s.accountKey, s.accountURL, nonce)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, body
}

// order places an order for the endorsement key, runs the EK activation with
// the evidence answer gives for the challenge's nonce (nil: none), and returns
// the status of the authorization that decides whether the order may be
// finalized.
func (s *orderSuite) order(t *testing.T, answer func(nonce string) *evidence01.Evidence) string {
	t.Helper()
	order, err := challenges.CreateOrder(s.client, s.url, s.accountKey, s.accountURL,
		[]challenges.Identifier{{Type: common.AuthzTypePermanentIdentifier, Value: s.identifier}})
	require.NoError(t, err)
	require.Len(t, order.Authorizations, 1)
	authz, err := challenges.FetchAuthorization(s.client, order.Authorizations[0], s.accountKey, s.accountURL, s.url)
	require.NoError(t, err)
	challenge := challenges.FindByType(authz, common.ChallengeTypeEndorse01)
	require.NotNil(t, challenge, "the order offers endorse-01")
	require.NotEmpty(t, challenge.Nonce, "the challenge carries the nonce the evidence is bound to")

	status, body := s.post(t, challenge.URL, map[string]string{
		"activationKey": base64.RawURLEncoding.EncodeToString([]byte("activation-key-public")),
	})
	require.Equal(t, http.StatusOK, status, "begin the activation: %s", body)

	completion := map[string]any{
		"challengeId": orderActivationID,
		"secret":      base64.RawURLEncoding.EncodeToString([]byte(orderSecret)),
	}
	if evidence := answer(challenge.Nonce); evidence != nil {
		encoded, err := json.Marshal(evidence)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(encoded, &completion))
	}
	_, body = s.post(t, challenge.URL, completion)
	t.Logf("answer: %s", body)

	authz, err = challenges.FetchAuthorization(s.client, order.Authorizations[0], s.accountKey, s.accountURL, s.url)
	require.NoError(t, err)
	return authz.Status
}

func noEvidence(string) *evidence01.Evidence { return nil }

// TestEndorse01_OrderNeedsHardwareEvidence runs whole orders: the account's
// binding alone certifies no endorsement key unless its tenant opted out, and
// what evidence is sent has to be of the device the factory recorded.
func TestEndorse01_OrderNeedsHardwareEvidence(t *testing.T) {
	t.Run("evidence of the recorded device is accepted", func(t *testing.T) {
		s := newOrderSuite(t, false)
		status := s.order(t, func(nonce string) *evidence01.Evidence { return s.evidence(t, orderTestDevice, nonce) })
		assert.Equal(t, common.StatusValid, status)
	})

	t.Run("no evidence is refused", func(t *testing.T) {
		assert.Equal(t, common.StatusInvalid, newOrderSuite(t, false).order(t, noEvidence))
	})

	t.Run("no evidence is accepted in a tenant that opted out", func(t *testing.T) {
		assert.Equal(t, common.StatusValid, newOrderSuite(t, true).order(t, noEvidence))
	})

	t.Run("evidence of another device is refused, opted out or not", func(t *testing.T) {
		for _, waived := range []bool{false, true} {
			s := newOrderSuite(t, waived)
			status := s.order(t, func(nonce string) *evidence01.Evidence { return s.evidence(t, "device-0002", nonce) })
			assert.Equal(t, common.StatusInvalid, status, "waived: %t", waived)
		}
	})
}

// newOrderEK is a fresh endorsement key's public half in PKIX DER.
func newOrderEK() ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(key.Public())
}
