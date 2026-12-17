package ca

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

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

// newIssuanceLogTestCA builds and initialises a CA whose construction
// parameters mutate sets; a nil mutate leaves both IssuanceLog and
// UnloggedIssuance unset, the default a node gets.
func newIssuanceLogTestCA(t *testing.T, mutate func(*MultiIdentityParams)) *CA {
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

	params := &MultiIdentityParams{
		Config:          config,
		KeyStore:        backend,
		BackendForStore: singleBackendFactory(backend),
		RevocationStore: storage.NewMemory(),
		CertStore:       cs,
	}
	if mutate != nil {
		mutate(params)
	}
	caIface, err := NewFromMultiIdentityConfig(params)
	require.NoError(t, err)
	require.NoError(t, caIface.Init(context.Background()))
	concrete, ok := caIface.(*CA)
	require.True(t, ok)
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

// Issuance with a log writes one cert-issued entry naming the certificate.
func TestIssuanceLog_WritesCertIssuedEntry(t *testing.T) {
	log := &recordingIssuanceLog{}
	ca := newIssuanceLogTestCA(t, func(p *MultiIdentityParams) { p.IssuanceLog = log })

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
// neither returned nor stored.
func TestIssuanceLog_AppendFailureRefusesIssuance(t *testing.T) {
	cause := errors.New("log unavailable")
	ca := newIssuanceLogTestCA(t, func(p *MultiIdentityParams) {
		p.IssuanceLog = &recordingIssuanceLog{err: cause}
	})

	issued, err := ca.IssueCertificate(context.Background(), issuanceLogTestRequest())
	require.ErrorIs(t, err, ErrIssuanceLogFailed)
	require.ErrorIs(t, err, cause)
	assert.Nil(t, issued)

	_, err = ca.certStore.GetCertificate("logged.example.com")
	assert.Error(t, err, "a certificate whose log entry failed must not be stored")
}

// UnloggedIssuance is the documented opt-out: it issues with no log.
func TestIssuanceLog_UnloggedOptOutIssues(t *testing.T) {
	ca := newIssuanceLogTestCA(t, func(p *MultiIdentityParams) { p.UnloggedIssuance = true })

	issued, err := ca.IssueCertificate(context.Background(), issuanceLogTestRequest())
	require.NoError(t, err)
	require.NotNil(t, issued)
}

// Setting both a log and the opt-out is contradictory and refused at
// construction.
func TestIssuanceLog_LogAndOptOutRefused(t *testing.T) {
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	config := DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Issuance Log Test Root CA"
	config.Identity[0].Keys[0].KeyType = "CA"

	_, err = NewFromMultiIdentityConfig(&MultiIdentityParams{
		Config:           config,
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		RevocationStore:  storage.NewMemory(),
		CertStore:        cs,
		IssuanceLog:      &recordingIssuanceLog{},
		UnloggedIssuance: true,
	})
	require.ErrorIs(t, err, ErrIssuanceLogConflict)
}
