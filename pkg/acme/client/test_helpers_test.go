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

package client

import (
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
	"log/slog"
	"math/big"
	"net/http"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"

	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

var errNotFound = errors.New("not found")

// newTestAttestedKey stands in for a TPM's attested key in tests of the ACME
// flow around device-attest-01 rather than of the attestation: a software
// P-256 key, and a challenge response whose attObj carries the key
// authorization it answers, so a test can see which challenge it was made for. The
// statement a real TPM produces is exercised in tpm_simulator_test.go.
func newTestAttestedKey(keyAuth string) (*AttestedKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	statement, err := json.Marshal(deviceattest01.AttestationRequest{AttObj: base64.RawURLEncoding.EncodeToString([]byte(keyAuth))})
	if err != nil {
		return nil, err
	}
	return &AttestedKey{Statement: statement, Signer: key}, nil
}

// mockStorage implements GenericDAO[*entities.ACMEAccount] for testing
type mockStorage struct {
	accounts     map[uint64]*entities.ACMEAccount
	certificates map[uint64]*entities.ACMECertificate
	orders       map[uint64]*entities.ACMEOrder
	saveError    error // Optional error to return from Save
}

func newMockStorage() *mockStorage {
	return &mockStorage{
		accounts:     make(map[uint64]*entities.ACMEAccount),
		certificates: make(map[uint64]*entities.ACMECertificate),
		orders:       make(map[uint64]*entities.ACMEOrder),
	}
}

func (m *mockStorage) Save(_ context.Context, account *entities.ACMEAccount) error {
	if m.saveError != nil {
		return m.saveError
	}
	m.accounts[1] = account
	return nil
}

func (m *mockStorage) SaveWithCondition(_ context.Context, _ *entities.ACMEAccount, _ qrdbsdk.Condition) error {
	panic("not implemented")
}

func (m *mockStorage) GetByNaturalKey(_ context.Context, _ string) (*entities.ACMEAccount, error) {
	panic("not implemented")
}

func (m *mockStorage) CompareAndSwap(_ context.Context, _, _ *entities.ACMEAccount) (bool, error) {
	panic("not implemented")
}

func (m *mockStorage) DeleteIfMatch(_ context.Context, _ *entities.ACMEAccount) (bool, error) {
	panic("not implemented")
}

func (m *mockStorage) SaveIfAbsent(_ context.Context, _ *entities.ACMEAccount) (bool, error) {
	panic("not implemented")
}

func (m *mockStorage) Get(_ context.Context, id uint64) (*entities.ACMEAccount, error) {
	if acc, ok := m.accounts[id]; ok {
		return acc, nil
	}
	return nil, errNotFound
}

func (m *mockStorage) Delete(_ context.Context, account *entities.ACMEAccount) error {
	delete(m.accounts, account.ID)
	return nil
}

func (m *mockStorage) Count(_ context.Context) (int, error) {
	return len(m.accounts), nil
}

func (m *mockStorage) Page(_ context.Context, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.ACMEAccount], error) {
	panic("not implemented")
}

func (m *mockStorage) ForEachPage(_ context.Context, _ qrdbsdk.PageQuery, _ qrdbsdk.PagerFunc[*entities.ACMEAccount]) error {
	panic("not implemented")
}

func (m *mockStorage) EntityType() string {
	return "accounts"
}

func (m *mockStorage) QueryByIndex(_ context.Context, _ string, _ interface{}) ([]*entities.ACMEAccount, error) {
	panic("not implemented")
}

func (m *mockStorage) QueryByCompoundIndex(_ context.Context, _ string, _ []interface{}) ([]*entities.ACMEAccount, error) {
	panic("not implemented")
}

func (m *mockStorage) ScanByCompoundIndex(_ context.Context, _ string, _ []interface{}, _, _ interface{}) ([]*entities.ACMEAccount, error) {
	panic("not implemented")
}

func (m *mockStorage) QueryOneByIndex(_ context.Context, _ string, _ interface{}) (*entities.ACMEAccount, error) {
	panic("not implemented")
}

func (m *mockStorage) ScanByIndex(_ context.Context, _ string, _, _ interface{}) ([]*entities.ACMEAccount, error) {
	panic("not implemented")
}

func (m *mockStorage) PageByIndex(_ context.Context, _ string, _ interface{}, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.ACMEAccount], error) {
	panic("not implemented")
}

func (m *mockStorage) CountByIndex(_ context.Context, _ string, _ interface{}) (int, error) {
	panic("not implemented")
}

func (m *mockStorage) Find(_ context.Context) *qrdbsdk.QueryBuilder[*entities.ACMEAccount] {
	panic("not implemented")
}

// mockCertStorage implements GenericDAO[*entities.ACMECertificate]
type mockCertStorage struct {
	certificates map[uint64]*entities.ACMECertificate
}

func newMockCertStorage() *mockCertStorage {
	return &mockCertStorage{
		certificates: make(map[uint64]*entities.ACMECertificate),
	}
}

func (m *mockCertStorage) Save(_ context.Context, cert *entities.ACMECertificate) error {
	m.certificates[1] = cert
	return nil
}

func (m *mockCertStorage) SaveWithCondition(_ context.Context, _ *entities.ACMECertificate, _ qrdbsdk.Condition) error {
	panic("not implemented")
}

func (m *mockCertStorage) GetByNaturalKey(_ context.Context, _ string) (*entities.ACMECertificate, error) {
	panic("not implemented")
}

func (m *mockCertStorage) CompareAndSwap(_ context.Context, _, _ *entities.ACMECertificate) (bool, error) {
	panic("not implemented")
}

func (m *mockCertStorage) DeleteIfMatch(_ context.Context, _ *entities.ACMECertificate) (bool, error) {
	panic("not implemented")
}

func (m *mockCertStorage) SaveIfAbsent(_ context.Context, cert *entities.ACMECertificate) (bool, error) {
	// Mirrors Save's simplified single-slot-at-key-1 model: this mock
	// predates entity-ID-based keying and isn't used to exercise collision
	// detection (see pkg/acme/storage's own tests for that).
	if _, exists := m.certificates[1]; exists {
		return false, nil
	}
	m.certificates[1] = cert
	return true, nil
}

func (m *mockCertStorage) Get(_ context.Context, id uint64) (*entities.ACMECertificate, error) {
	if cert, ok := m.certificates[id]; ok {
		return cert, nil
	}
	return nil, errNotFound
}

func (m *mockCertStorage) Delete(_ context.Context, _ *entities.ACMECertificate) error {
	return nil
}

func (m *mockCertStorage) Count(_ context.Context) (int, error) {
	return len(m.certificates), nil
}

func (m *mockCertStorage) Page(_ context.Context, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.ACMECertificate], error) {
	panic("not implemented")
}

func (m *mockCertStorage) ForEachPage(_ context.Context, _ qrdbsdk.PageQuery, _ qrdbsdk.PagerFunc[*entities.ACMECertificate]) error {
	panic("not implemented")
}

func (m *mockCertStorage) EntityType() string {
	return "certificates"
}

func (m *mockCertStorage) QueryByIndex(_ context.Context, _ string, _ interface{}) ([]*entities.ACMECertificate, error) {
	panic("not implemented")
}

func (m *mockCertStorage) QueryByCompoundIndex(_ context.Context, _ string, _ []interface{}) ([]*entities.ACMECertificate, error) {
	panic("not implemented")
}

func (m *mockCertStorage) ScanByCompoundIndex(_ context.Context, _ string, _ []interface{}, _, _ interface{}) ([]*entities.ACMECertificate, error) {
	panic("not implemented")
}

func (m *mockCertStorage) QueryOneByIndex(_ context.Context, _ string, _ interface{}) (*entities.ACMECertificate, error) {
	panic("not implemented")
}

func (m *mockCertStorage) ScanByIndex(_ context.Context, _ string, _, _ interface{}) ([]*entities.ACMECertificate, error) {
	panic("not implemented")
}

func (m *mockCertStorage) PageByIndex(_ context.Context, _ string, _ interface{}, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.ACMECertificate], error) {
	panic("not implemented")
}

func (m *mockCertStorage) CountByIndex(_ context.Context, _ string, _ interface{}) (int, error) {
	panic("not implemented")
}

func (m *mockCertStorage) Find(_ context.Context) *qrdbsdk.QueryBuilder[*entities.ACMECertificate] {
	panic("not implemented")
}

// mockOrderStorage implements GenericDAO[*entities.ACMEOrder]
type mockOrderStorage struct {
	orders map[uint64]*entities.ACMEOrder
}

func newMockOrderStorage() *mockOrderStorage {
	return &mockOrderStorage{
		orders: make(map[uint64]*entities.ACMEOrder),
	}
}

func (m *mockOrderStorage) Save(_ context.Context, order *entities.ACMEOrder) error {
	m.orders[1] = order
	return nil
}

func (m *mockOrderStorage) SaveWithCondition(_ context.Context, _ *entities.ACMEOrder, _ qrdbsdk.Condition) error {
	panic("not implemented")
}

func (m *mockOrderStorage) GetByNaturalKey(_ context.Context, _ string) (*entities.ACMEOrder, error) {
	panic("not implemented")
}

func (m *mockOrderStorage) CompareAndSwap(_ context.Context, _, _ *entities.ACMEOrder) (bool, error) {
	panic("not implemented")
}

func (m *mockOrderStorage) DeleteIfMatch(_ context.Context, _ *entities.ACMEOrder) (bool, error) {
	panic("not implemented")
}

func (m *mockOrderStorage) SaveIfAbsent(_ context.Context, _ *entities.ACMEOrder) (bool, error) {
	panic("not implemented")
}

func (m *mockOrderStorage) Get(_ context.Context, id uint64) (*entities.ACMEOrder, error) {
	if order, ok := m.orders[id]; ok {
		return order, nil
	}
	return nil, errNotFound
}

func (m *mockOrderStorage) Delete(_ context.Context, _ *entities.ACMEOrder) error {
	return nil
}

func (m *mockOrderStorage) Count(_ context.Context) (int, error) {
	return len(m.orders), nil
}

func (m *mockOrderStorage) Page(_ context.Context, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.ACMEOrder], error) {
	panic("not implemented")
}

func (m *mockOrderStorage) ForEachPage(_ context.Context, _ qrdbsdk.PageQuery, _ qrdbsdk.PagerFunc[*entities.ACMEOrder]) error {
	panic("not implemented")
}

func (m *mockOrderStorage) EntityType() string {
	return "orders"
}

func (m *mockOrderStorage) QueryByIndex(_ context.Context, _ string, _ interface{}) ([]*entities.ACMEOrder, error) {
	panic("not implemented")
}

func (m *mockOrderStorage) QueryByCompoundIndex(_ context.Context, _ string, _ []interface{}) ([]*entities.ACMEOrder, error) {
	panic("not implemented")
}

func (m *mockOrderStorage) ScanByCompoundIndex(_ context.Context, _ string, _ []interface{}, _, _ interface{}) ([]*entities.ACMEOrder, error) {
	panic("not implemented")
}

func (m *mockOrderStorage) QueryOneByIndex(_ context.Context, _ string, _ interface{}) (*entities.ACMEOrder, error) {
	panic("not implemented")
}

func (m *mockOrderStorage) ScanByIndex(_ context.Context, _ string, _, _ interface{}) ([]*entities.ACMEOrder, error) {
	panic("not implemented")
}

func (m *mockOrderStorage) PageByIndex(_ context.Context, _ string, _ interface{}, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.ACMEOrder], error) {
	panic("not implemented")
}

func (m *mockOrderStorage) CountByIndex(_ context.Context, _ string, _ interface{}) (int, error) {
	panic("not implemented")
}

func (m *mockOrderStorage) Find(_ context.Context) *qrdbsdk.QueryBuilder[*entities.ACMEOrder] {
	panic("not implemented")
}

// generateTestCertificate generates a self-signed certificate for testing
func generateTestCertificate(t *testing.T, commonName string) (*x509.Certificate, crypto.Signer) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert, privateKey
}

// generateSerial generates a random serial number for certificates
func generateSerial(t *testing.T) *big.Int {
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	return serialNumber
}

func createTestClientWithLoggerCoverage90(directoryURL string) *Client {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	config := &Config{
		DirectoryURL: directoryURL,
	}

	httpClient := &http.Client{
		Transport: &http.Transport{},
		Timeout:   10 * time.Second,
	}

	return &Client{
		config:        config,
		httpClient:    httpClient,
		accountSigner: key,
		logger:        slog.Default(),
	}
}

func createCov90TestCert(t *testing.T, cn string) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	return cert
}

func createCov91TestCert(t *testing.T, cn string, validity time.Duration) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	return cert
}

// cov91MockChallengeSolver for testing
type cov91MockChallengeSolver struct {
	solveErr   error
	cleanupErr error
}

func (m *cov91MockChallengeSolver) Type() string {
	return "mock-01"
}

func (m *cov91MockChallengeSolver) Solve(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
	return m.solveErr
}

func (m *cov91MockChallengeSolver) Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error {
	return m.cleanupErr
}

// coveragePushDNSProvider implements providers.Provider with fixed results
type coveragePushDNSProvider struct {
	presentError error
	cleanupError error
}

func (m *coveragePushDNSProvider) Present(ctx context.Context, domain, fqdn, value string) error {
	return m.presentError
}

func (m *coveragePushDNSProvider) CleanUp(ctx context.Context, domain, fqdn, value string) error {
	return m.cleanupError
}

// coveragePushTPMModule implements TPMModule with fixed results
type coveragePushTPMModule struct {
	ekPubKey         crypto.PublicKey
	ekCert           *x509.Certificate
	ekAttrs          *KeyAttributes
	iakAttrs         *KeyAttributes
	idevidCSR        *IDevIDCSR
	activatedSecret  []byte
	ekCertError      error
	ekAttrsError     error
	iakAttrsError    error
	idevidCSRError   error
	activateError    error
	attestErr        error
	provisionEKError error
	closeError       error
}

func (m *coveragePushTPMModule) EK() crypto.PublicKey {
	return m.ekPubKey
}

func (m *coveragePushTPMModule) EKCertificate() (*x509.Certificate, error) {
	if m.ekCertError != nil {
		return nil, m.ekCertError
	}
	return m.ekCert, nil
}

func (m *coveragePushTPMModule) EKAttributes() (*KeyAttributes, error) {
	if m.ekAttrsError != nil {
		return nil, m.ekAttrsError
	}
	return m.ekAttrs, nil
}

func (m *coveragePushTPMModule) TPMManufacturer() (string, error) { return testTPMManufacturer, nil }

func (m *coveragePushTPMModule) TPMDescription() (*TPMDescription, error) {
	return testTPMDescription(), nil
}

func (m *coveragePushTPMModule) IAKAttributes() (*KeyAttributes, error) {
	if m.iakAttrsError != nil {
		return nil, m.iakAttrsError
	}
	return m.iakAttrs, nil
}

func (m *coveragePushTPMModule) CreateIDevID(qualifyingData []byte) (*IDevIDCSR, error) {
	if m.idevidCSRError != nil {
		return nil, m.idevidCSRError
	}
	return m.idevidCSR, nil
}

func (m *coveragePushTPMModule) ActivateCredential(credentialBlob, encryptedSecret []byte) ([]byte, error) {
	if m.activateError != nil {
		return nil, m.activateError
	}
	return m.activatedSecret, nil
}

func (m *coveragePushTPMModule) ProvisionEKCert(certDER []byte) error {
	return m.provisionEKError
}

func (m *coveragePushTPMModule) ProvisionIAKCert(cert *x509.Certificate) error {
	return nil
}

// DeviceIdentity implements TPMModule with the fixed test identity.
func (m *coveragePushTPMModule) DeviceIdentity() (string, error) { return testDeviceIdentity, nil }

func (m *coveragePushTPMModule) CreateAttestedKey(name, keyAuth string) (*AttestedKey, error) {
	if m.attestErr != nil {
		return nil, m.attestErr
	}
	return newTestAttestedKey(keyAuth)
}

func (m *coveragePushTPMModule) Close() error {
	return m.closeError
}
