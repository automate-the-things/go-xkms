package ca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingIssuanceLog is an IssuanceLog that keeps every entry it is given,
// or refuses every append with err.
type recordingIssuanceLog struct {
	mu      sync.Mutex
	entries []IssuedEntry
	err     error
}

func (l *recordingIssuanceLog) AppendIssued(_ context.Context, entry *IssuedEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	l.entries = append(l.entries, *entry)
	return nil
}

// loggedSerial reports whether the log holds a cert-issued entry for cert.
func (l *recordingIssuanceLog) loggedSerial(cert *x509.Certificate) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.entries {
		if e.Serial != nil && e.Serial.Cmp(cert.SerialNumber) == 0 &&
			e.CertificateSHA256 == sha256.Sum256(cert.Raw) {
			return true
		}
	}
	return false
}

// issuanceLogCountingSigner counts every signature it makes.
type issuanceLogCountingSigner struct {
	crypto.Signer
	calls atomic.Int32
}

func (s *issuanceLogCountingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls.Add(1)
	return s.Signer.Sign(r, digest, opts)
}

// issuanceLogCountingSerials counts every serial it reserves.
type issuanceLogCountingSerials struct {
	SerialGenerator
	calls atomic.Int32
}

func (s *issuanceLogCountingSerials) Generate(ctx context.Context) (*big.Int, error) {
	s.calls.Add(1)
	return s.SerialGenerator.Generate(ctx)
}

// newIssuanceLogTestParams returns construction parameters for a root-only
// CA with neither IssuanceLog nor UnloggedIssuance set, the default a node
// gets.
func newIssuanceLogTestParams(t *testing.T) *MultiIdentityParams {
	t.Helper()
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)

	config := DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Issuance Log Test Root CA"
	config.Identity[0].Subject.Organization = "Test Organization"
	config.Identity[0].Keys[0].KeyType = "CA"

	return &MultiIdentityParams{
		Config:          config,
		KeyStore:        backend,
		BackendForStore: singleBackendFactory(backend),
		RevocationStore: storage.NewMemory(),
		CertStore:       cs,
	}
}

// newIssuanceLogTestCA builds and initialises a CA, then gives it log as
// its transparency log with no opt-out: a nil log leaves the CA with
// neither, the default a node gets. The hierarchy is created unlogged so
// that the tests below see only the issuance they make.
func newIssuanceLogTestCA(t *testing.T, log IssuanceLog) *CA {
	t.Helper()
	return newIssuanceLogTestCAFrom(t, newIssuanceLogTestParams(t), log)
}

// newIssuanceLogTestCAFrom is newIssuanceLogTestCA over params.
func newIssuanceLogTestCAFrom(t *testing.T, params *MultiIdentityParams, log IssuanceLog) *CA {
	t.Helper()
	params.UnloggedIssuance = true
	caIface, err := NewFromMultiIdentityConfig(params)
	require.NoError(t, err)
	require.NoError(t, caIface.Init(context.Background()))
	concrete, ok := caIface.(*CA)
	require.True(t, ok)
	concrete.unloggedIssuance = false
	concrete.issuanceLog = log
	return concrete
}

func issuanceLogTestRequest() *CertificateRequest {
	return &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "logged.example.com", Organization: "Test Org"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"logged.example.com"}},
		Valid:    30,
	}
}

func issuanceLogTestCSR(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "logged.example.com"},
		DNSNames: []string{"logged.example.com"},
	}, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// A node with no transparency log and no explicit opt-out refuses to issue
// (#2661): every certificate issued by default has its log entry.
func TestIssuanceLog_RefusesWithoutLog(t *testing.T) {
	ca := newIssuanceLogTestCA(t, nil)

	issued, err := ca.IssueCertificate(context.Background(), issuanceLogTestRequest())
	require.ErrorIs(t, err, ErrIssuanceLogRequired)
	assert.Nil(t, issued)

	_, err = ca.certStore.GetCertificate("logged.example.com")
	assert.Error(t, err, "a refused certificate must not be stored")
}

// A refused issuance creates nothing: no key in the keystore and no serial
// reserved, however often it is asked for.
func TestIssuanceLog_RefusalGeneratesNoKeyOrSerial(t *testing.T) {
	ca := newIssuanceLogTestCA(t, nil)
	serials := &issuanceLogCountingSerials{SerialGenerator: ca.serialGen}
	ca.serialGen = serials

	req := issuanceLogTestRequest()
	_, err := ca.IssueCertificate(context.Background(), req)
	require.ErrorIs(t, err, ErrIssuanceLogRequired)
	assert.Nil(t, req.KeyAttributes, "no key attributes were resolved, so no key was generated")

	_, err = ca.SignCSR(context.Background(), issuanceLogTestCSR(t), &SignOptions{TenantID: testTenant})
	require.ErrorIs(t, err, ErrIssuanceLogRequired)

	_, err = ca.ReserveSerial(context.Background())
	require.ErrorIs(t, err, ErrIssuanceLogRequired)

	assert.Zero(t, serials.calls.Load(), "a refused issuance must reserve no serial")
}

// The refusal comes before signing: an issuer signer passed through SignCSR
// is never asked for a signature when the CA has no log.
func TestIssuanceLog_RefusalSignsNothing(t *testing.T) {
	ca := newIssuanceLogTestCA(t, nil)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Tenant CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	issuerCert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	signer := &issuanceLogCountingSigner{Signer: key}
	cert, err := ca.SignCSR(context.Background(), issuanceLogTestCSR(t), &SignOptions{
		TenantID:   testTenant,
		Signer:     signer,
		IssuerCert: issuerCert,
	})
	require.ErrorIs(t, err, ErrIssuanceLogRequired)
	assert.Nil(t, cert)
	assert.Zero(t, signer.calls.Load(), "a refused issuance must sign nothing")
}

// Issuance with a log writes one cert-issued entry naming the certificate.
func TestIssuanceLog_WritesCertIssuedEntry(t *testing.T) {
	log := &recordingIssuanceLog{}
	ca := newIssuanceLogTestCA(t, log)

	issued, err := ca.IssueCertificate(context.Background(), issuanceLogTestRequest())
	require.NoError(t, err)
	require.NotNil(t, issued)

	require.Len(t, log.entries, 1)
	entry := log.entries[0]
	assert.Equal(t, EntryKindCertIssued, entry.Kind)
	assert.Equal(t, sha256.Sum256(issued.Certificate.Raw), entry.CertificateSHA256)
	require.NotNil(t, entry.Serial)
	assert.Zero(t, entry.Serial.Cmp(issued.Certificate.SerialNumber))
	assert.Equal(t, testTenant, entry.TenantID)
	assert.NotEmpty(t, entry.Profile)
}

// A log that refuses the append refuses the issuance: the certificate is
// neither returned nor stored, and the key the call generated for it is
// removed again.
func TestIssuanceLog_AppendFailureRefusesIssuance(t *testing.T) {
	cause := errors.New("log unavailable")
	ca := newIssuanceLogTestCA(t, &recordingIssuanceLog{err: cause})

	req := issuanceLogTestRequest()
	issued, err := ca.IssueCertificate(context.Background(), req)
	require.ErrorIs(t, err, ErrIssuanceLogFailed)
	require.ErrorIs(t, err, cause)
	assert.Nil(t, issued)

	_, err = ca.certStore.GetCertificate("logged.example.com")
	assert.Error(t, err, "a certificate whose log entry failed must not be stored")

	require.NotNil(t, req.KeyAttributes)
	_, err = ca.keyStore.Signer(context.Background(), req.KeyAttributes)
	assert.Error(t, err, "the key generated for a refused certificate must not be kept")
}

// A key that existed before the call is never removed when the append
// fails.
func TestIssuanceLog_AppendFailureKeepsExistingKey(t *testing.T) {
	ca := newIssuanceLogTestCA(t, &recordingIssuanceLog{err: errors.New("log unavailable")})

	req := issuanceLogTestRequest()
	_, err := ca.getOrGenerateKey(context.Background(), req)
	require.NoError(t, err)

	_, err = ca.IssueCertificate(context.Background(), req)
	require.ErrorIs(t, err, ErrIssuanceLogFailed)

	_, err = ca.keyStore.Signer(context.Background(), req.KeyAttributes)
	assert.NoError(t, err, "a pre-existing key must survive a failed append")
}

// UnloggedIssuance is the documented opt-out: it issues with no log.
func TestIssuanceLog_UnloggedOptOutIssues(t *testing.T) {
	ca := newIssuanceLogTestCA(t, nil)
	ca.unloggedIssuance = true

	issued, err := ca.IssueCertificate(context.Background(), issuanceLogTestRequest())
	require.NoError(t, err)
	require.NotNil(t, issued)
}

// Setting both a log and the opt-out is contradictory and refused at
// construction.
func TestIssuanceLog_LogAndOptOutRefused(t *testing.T) {
	params := newIssuanceLogTestParams(t)
	params.IssuanceLog = &recordingIssuanceLog{}
	params.UnloggedIssuance = true

	_, err := NewFromMultiIdentityConfig(params)
	require.ErrorIs(t, err, ErrIssuanceLogConflict)
}

// The CA's own certificates are issuances too: Init refuses to create a
// root with no log, writes the root's entry to a log it has, and refuses
// when that entry cannot be written.
func TestIssuanceLog_InitLogsRootCertificate(t *testing.T) {
	t.Run("no log", func(t *testing.T) {
		caIface, err := NewFromMultiIdentityConfig(newIssuanceLogTestParams(t))
		require.NoError(t, err)
		require.ErrorIs(t, caIface.Init(context.Background()), ErrIssuanceLogRequired)
	})

	t.Run("log", func(t *testing.T) {
		log := &recordingIssuanceLog{}
		params := newIssuanceLogTestParams(t)
		params.IssuanceLog = log
		caIface, err := NewFromMultiIdentityConfig(params)
		require.NoError(t, err)
		require.NoError(t, caIface.Init(context.Background()))
		root, err := caIface.CACertificate()
		require.NoError(t, err)
		assert.True(t, log.loggedSerial(root), "the root certificate must have its cert-issued entry")
	})

	t.Run("intermediate", func(t *testing.T) {
		log := &recordingIssuanceLog{}
		params := newIssuanceLogTestParams(t)
		withTestEndorsementIdentity(params.Config)
		params.IssuanceLog = log
		caIface, err := NewFromMultiIdentityConfig(params)
		require.NoError(t, err)
		require.NoError(t, caIface.Init(context.Background()))
		concrete, ok := caIface.(*CA)
		require.True(t, ok)
		endorsement, err := concrete.EndorsementIssuerCertificate()
		require.NoError(t, err)
		assert.True(t, log.loggedSerial(endorsement), "an intermediate CA certificate must have its cert-issued entry")
	})

	t.Run("append fails", func(t *testing.T) {
		params := newIssuanceLogTestParams(t)
		params.IssuanceLog = &recordingIssuanceLog{err: errors.New("log unavailable")}
		caIface, err := NewFromMultiIdentityConfig(params)
		require.NoError(t, err)
		require.ErrorIs(t, caIface.Init(context.Background()), ErrIssuanceLogFailed)
	})
}

// A subordinate CA certificate follows the same policy as a leaf.
func TestIssuanceLog_SubordinateCA(t *testing.T) {
	request := func(t *testing.T) *SubordinateCARequest {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return &SubordinateCARequest{
			Subject:   pkix.Name{CommonName: "Logged Subordinate"},
			PublicKey: key.Public(),
			NameConstraints: &NameConstraints{
				Critical:          true,
				PermittedIPRanges: []*net.IPNet{mustCIDR(t, "198.51.100.0/24")},
			},
			Validity: 24 * time.Hour,
		}
	}

	t.Run("no log", func(t *testing.T) {
		ca := newIssuanceLogTestCA(t, nil)
		_, err := ca.IssueSubordinateCA(context.Background(), request(t))
		require.ErrorIs(t, err, ErrIssuanceLogRequired)
	})

	t.Run("log", func(t *testing.T) {
		log := &recordingIssuanceLog{}
		ca := newIssuanceLogTestCA(t, log)
		cert, err := ca.IssueSubordinateCA(context.Background(), request(t))
		require.NoError(t, err)
		assert.True(t, log.loggedSerial(cert))
	})

	t.Run("append fails", func(t *testing.T) {
		ca := newIssuanceLogTestCA(t, &recordingIssuanceLog{err: errors.New("log unavailable")})
		_, err := ca.IssueSubordinateCA(context.Background(), request(t))
		require.ErrorIs(t, err, ErrIssuanceLogFailed)
		_, err = ca.certStore.GetCertificate("Logged Subordinate")
		assert.Error(t, err, "a subordinate whose log entry failed must not be stored")
	})
}

// A TCG device certificate follows the same policy as a leaf.
func TestIssuanceLog_TCGEndorsementCertificate(t *testing.T) {
	newCA := func(t *testing.T, log IssuanceLog) *CA {
		params := newIssuanceLogTestParams(t)
		withTestEndorsementIdentity(params.Config)
		return newIssuanceLogTestCAFrom(t, params, log)
	}
	issue := func(t *testing.T, ca *CA) (*x509.Certificate, error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return ca.IssueEKCertificate(context.Background(), withTestEKTPM(&CertificateRequest{
			TenantID:    testTenant,
			Subject:     Subject{CommonName: "tpm-ek", Organization: "Test Organization"},
			ProdModel:   "model-1",
			ProdSerial:  "serial-1",
			PermanentID: "perm-1",
		}), &key.PublicKey)
	}

	t.Run("no log", func(t *testing.T) {
		_, err := issue(t, newCA(t, nil))
		require.ErrorIs(t, err, ErrIssuanceLogRequired)
	})

	t.Run("log", func(t *testing.T) {
		log := &recordingIssuanceLog{}
		cert, err := issue(t, newCA(t, log))
		require.NoError(t, err)
		assert.True(t, log.loggedSerial(cert))
	})

	t.Run("append fails", func(t *testing.T) {
		_, err := issue(t, newCA(t, &recordingIssuanceLog{err: errors.New("log unavailable")}))
		require.ErrorIs(t, err, ErrIssuanceLogFailed)
	})
}
