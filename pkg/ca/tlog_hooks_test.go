package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"
)

// tlogRecorder is a tlog.Appender recording every (log, entry) pair.
type tlogRecorder struct {
	logs    []string
	entries []map[string]any
}

func (r *tlogRecorder) Append(_ context.Context, log string, entry []byte) error {
	var m map[string]any
	if err := json.Unmarshal(entry, &m); err != nil {
		return err
	}
	r.logs = append(r.logs, log)
	r.entries = append(r.entries, m)
	return nil
}

func newTlogHookCA(t *testing.T, rec tlog.Appender) *CA {
	t.Helper()
	return newTlogHookCAStore(t, rec, storage.NewMemory())
}

// newTlogHookCAStore is newTlogHookCA over the given revocation store.
func newTlogHookCAStore(t *testing.T, rec tlog.Appender, revocations storage.Backend) *CA {
	t.Helper()
	sw, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: sw, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	config := DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Tlog Root CA"
	config.Identity[0].Subject.Organization = "Test Organization"
	config.Identity[0].Keys[0].KeyType = "CA"
	iface, err := NewFromMultiIdentityConfig(&MultiIdentityParams{
		Config:          config,
		KeyStore:        backend,
		BackendForStore: singleBackendFactory(backend),
		RevocationStore: revocations,
		CertStore:       cs,
		TransparencyLog: rec,
	})
	require.NoError(t, err)
	require.NoError(t, iface.Init(context.Background()))
	return iface.(*CA)
}

func tlogCSR(t *testing.T, cn string) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
	}, k)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestTlogHook_IssuanceAppendsCertIssued(t *testing.T) {
	rec := &tlogRecorder{}
	c := newTlogHookCA(t, rec)
	rec.logs, rec.entries = nil, nil
	cert, err := c.SignCSR(context.Background(), tlogCSR(t, "leaf.example.com"),
		&SignOptions{Profile: "server", TenantID: "acme"})
	require.NoError(t, err)

	require.Equal(t, []string{tlog.LogIssuance}, rec.logs)
	sum := sha256.Sum256(cert.Raw)
	require.Equal(t, map[string]any{
		"kind":    tlog.KindCertIssued,
		"sha256":  hex.EncodeToString(sum[:]),
		"serial":  cert.SerialNumber.Text(16),
		"profile": "server",
		"tenant":  "acme",
	}, rec.entries[0])
}

func TestTlogHook_DefaultProfileIssuanceRecordsTLSLeaf(t *testing.T) {
	rec := &tlogRecorder{}
	c := newTlogHookCA(t, rec)
	rec.logs, rec.entries = nil, nil
	_, err := c.SignCSR(context.Background(), tlogCSR(t, "default.example.com"), &SignOptions{TenantID: "acme"})
	require.NoError(t, err)

	require.Equal(t, []string{tlog.LogIssuance}, rec.logs)
	require.Equal(t, "tls-leaf", rec.entries[0]["profile"], "the resolved default profile is recorded")
}

// newTlogHierarchyCA builds a root and one intermediate over rec without initializing them.
func newTlogHierarchyCA(t *testing.T, rec tlog.Appender) *CA {
	t.Helper()
	sw, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: sw, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	config := DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Tlog Root CA"
	config.Identity[0].Subject.Organization = "Test Organization"
	config.Identity[0].Keys[0].KeyType = "CA"
	inter := config.Identity[0]
	inter.Keys = append(inter.Keys[:0:0], inter.Keys...)
	inter.Subject.CommonName = "Tlog Intermediate CA"
	config.Identity = append(config.Identity, inter)
	config.SelectedCA = 1
	iface, err := NewHierarchicalCA(&MultiIdentityParams{
		Config:          config,
		KeyStore:        backend,
		BackendForStore: singleBackendFactory(backend),
		RevocationStore: storage.NewMemory(),
		CertStore:       cs,
		TransparencyLog: rec,
	})
	require.NoError(t, err)
	return iface.(*CA)
}

func TestTlogHook_HierarchyInitAppendsRootAndIntermediate(t *testing.T) {
	rec := &tlogRecorder{}
	c := newTlogHierarchyCA(t, rec)
	require.NoError(t, c.Init(context.Background()))

	require.Equal(t, []string{tlog.LogIssuance, tlog.LogIssuance}, rec.logs)
	require.Equal(t, c.rootCert.SerialNumber.Text(16), rec.entries[0]["serial"])
	for _, e := range rec.entries {
		require.Equal(t, tlog.KindCertIssued, e["kind"])
		require.Equal(t, ProfileNameCA, e["profile"])
	}
	require.NotEqual(t, rec.entries[0]["serial"], rec.entries[1]["serial"])
}

func TestTlogHook_HierarchyInitDefersAppendsUntilTheLogAccepts(t *testing.T) {
	fl := &flakyTlog{down: true}
	c := newTlogHierarchyCA(t, fl)
	require.NoError(t, c.Init(context.Background()), "a log that cannot append yet does not fail CA init")
	require.Empty(t, fl.rec.logs)

	fl.down = false
	_, err := c.SignCSR(context.Background(), tlogCSR(t, "first.example.com"), &SignOptions{TenantID: "acme"})
	require.NoError(t, err)
	require.Len(t, fl.rec.logs, 3, "the deferred root and intermediate entries are appended before the first leaf")
	require.Equal(t, c.rootCert.SerialNumber.Text(16), fl.rec.entries[0]["serial"])
	require.Equal(t, ProfileNameCA, fl.rec.entries[1]["profile"])

	_, err = c.SignCSR(context.Background(), tlogCSR(t, "second.example.com"), &SignOptions{TenantID: "acme"})
	require.NoError(t, err)
	require.Len(t, fl.rec.logs, 4, "deferred entries are appended once")
}

// deferredPutFailStore refuses every write of a deferred issuance entry and
// passes all other writes to the wrapped store.
type deferredPutFailStore struct {
	storage.Backend
	fail bool
}

func (s *deferredPutFailStore) Put(ctx context.Context, key string, value []byte) error {
	if s.fail && strings.HasPrefix(key, deferredIssuanceKeyPrefix) {
		return errors.New("deferred store down")
	}
	return s.Backend.Put(ctx, key, value)
}

// TestTlogHook_RootInitStoresNoRootWithoutItsLogEntry pins the root order:
// when the log append and the deferred-entry write both fail, Init fails
// and no root certificate is stored, so a restart re-runs Init and the root
// that is finally stored has its issuance entry in the log.
func TestTlogHook_RootInitStoresNoRootWithoutItsLogEntry(t *testing.T) {
	sw, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: sw, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	revStore := &deferredPutFailStore{Backend: storage.NewMemory(), fail: true}
	build := func(log tlog.Appender) *CA {
		config := DefaultMultiIdentityCAConfig()
		config.Identity[0].Subject.CommonName = "Tlog Order Root CA"
		config.Identity[0].Subject.Organization = "Test Organization"
		config.Identity[0].Keys[0].KeyType = "CA"
		iface, err := NewHierarchicalCA(&MultiIdentityParams{
			Config:          config,
			KeyStore:        backend,
			BackendForStore: singleBackendFactory(backend),
			RevocationStore: revStore,
			CertStore:       cs,
			TransparencyLog: log,
		})
		require.NoError(t, err)
		return iface.(*CA)
	}

	down := &flakyTlog{down: true}
	first := build(down)
	require.Error(t, first.Init(context.Background()), "a root with no log entry and no deferred entry must fail Init")
	_, err = cs.GetCertificate("Tlog Order Root CA")
	require.Error(t, err, "the root must not be stored without its issuance entry")

	// Restart: the store has no root, so Load reports not-found and Init
	// runs again, this time with a log that accepts the entry.
	revStore.fail = false
	up := &flakyTlog{}
	second := build(up)
	require.ErrorIs(t, second.Load(context.Background()), ErrCertificateNotFound)
	require.NoError(t, second.Init(context.Background()))
	stored, err := cs.GetCertificate("Tlog Order Root CA")
	require.NoError(t, err)
	require.NotEmpty(t, up.rec.entries)
	require.Equal(t, stored.SerialNumber.Text(16), up.rec.entries[0]["serial"])
}

func TestTlogHook_PrecertificateAppendsNothing(t *testing.T) {
	rec := &tlogRecorder{}
	c := newTlogHookCA(t, rec)
	rec.logs, rec.entries = nil, nil
	_, err := c.SignCSR(context.Background(), tlogCSR(t, "pre.example.com"),
		&SignOptions{Precertificate: true, TenantID: "acme"})
	require.NoError(t, err)
	require.Empty(t, rec.logs)
}

type failingTlog struct{}

func (failingTlog) Append(context.Context, string, []byte) error { return errTlogDown }

var errTlogDown = &tlog.AppendError{Log: "x", Err: context.DeadlineExceeded}

func TestTlogHook_IssuanceAppendFailureIsAppendError(t *testing.T) {
	c := newTlogHookCA(t, failingTlog{})
	_, err := c.SignCSR(context.Background(), tlogCSR(t, "fail.example.com"), &SignOptions{TenantID: "acme"})
	var ae *tlog.AppendError
	require.ErrorAs(t, err, &ae)
	require.Equal(t, tlog.LogIssuance, ae.Log)
}

func TestTlogHook_RevokeAppendsRevokedOnce(t *testing.T) {
	rec := &tlogRecorder{}
	c := newTlogHookCA(t, rec)
	cert, err := c.SignCSR(context.Background(), tlogCSR(t, "rev.example.com"),
		&SignOptions{TenantID: "acme"})
	require.NoError(t, err)
	rec.logs, rec.entries = nil, nil

	require.NoError(t, c.Revoke(context.Background(), cert.SerialNumber, 1))
	require.ErrorIs(t, c.Revoke(context.Background(), cert.SerialNumber, 1), ErrAlreadyRevoked)

	require.Equal(t, []string{tlog.LogRevocation}, rec.logs)
	require.Equal(t, map[string]any{
		"kind":   tlog.KindRevoked,
		"serial": cert.SerialNumber.Text(16),
		"reason": RevocationReasonName(ReasonKeyCompromise),
	}, rec.entries[0])
}

// requireCertIssuedEntry fails unless rec holds a cert-issued entry for der.
func requireCertIssuedEntry(t *testing.T, rec *tlogRecorder, der []byte) map[string]any {
	t.Helper()
	sum := sha256.Sum256(der)
	want := hex.EncodeToString(sum[:])
	for i, e := range rec.entries {
		if e["kind"] == tlog.KindCertIssued && e["sha256"] == want {
			require.Equal(t, tlog.LogIssuance, rec.logs[i])
			return e
		}
	}
	t.Fatalf("no cert-issued entry for sha256 %s in %v", want, rec.entries)
	return nil
}

func TestTlogHook_SubordinateIssuanceAppendsCertIssued(t *testing.T) {
	rec := &tlogRecorder{}
	c := newTlogHookCA(t, rec)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert, err := c.IssueSubordinateCA(context.Background(), &SubordinateCARequest{
		Subject:         pkix.Name{CommonName: "Tlog Intermediate"},
		PublicKey:       k.Public(),
		NameConstraints: &NameConstraints{Critical: true, PermittedURIDomains: []string{"acme"}},
	})
	require.NoError(t, err)

	e := requireCertIssuedEntry(t, rec, cert.Raw)
	require.Equal(t, cert.SerialNumber.Text(16), e["serial"])
	require.Equal(t, ProfileNameCA, e["profile"])
}

func TestTlogHook_TCGIssuanceAppendsCertIssued(t *testing.T) {
	rec := &tlogRecorder{}
	c := createTestCAForTCG(t)
	c.transparencyLog = rec
	_, _, iakDER, idevidDER := enrollSoftwareDevice(t, c, softwareCSRModel, softwareCSRSerial)

	for _, der := range [][]byte{iakDER, idevidDER} {
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		e := requireCertIssuedEntry(t, rec, der)
		require.Equal(t, cert.SerialNumber.Text(16), e["serial"])
	}
}

func TestTlogHook_SubordinateAppendFailureFailsIssuance(t *testing.T) {
	c := newTlogHookCA(t, failingTlog{})
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = c.IssueSubordinateCA(context.Background(), &SubordinateCARequest{
		Subject:         pkix.Name{CommonName: "Tlog Intermediate"},
		PublicKey:       k.Public(),
		NameConstraints: &NameConstraints{Critical: true, PermittedURIDomains: []string{"acme"}},
	})
	var appendErr *tlog.AppendError
	require.ErrorAs(t, err, &appendErr)

	// A failed append leaves nothing published: the subordinate is neither
	// in the certificate store nor served by Certificate/CertificatePEM.
	_, err = c.certStore.GetCertificate("Tlog Intermediate")
	require.Error(t, err, "the subordinate must not be stored when its log append fails")
	_, err = c.Certificate(context.Background(), &types.KeyAttributes{CN: "Tlog Intermediate"})
	require.ErrorIs(t, err, ErrCertificateNotFound)
	_, err = c.CertificatePEM(context.Background(), "Tlog Intermediate")
	require.Error(t, err)
}

// flakyTlog fails every append while down is set and records otherwise.
type flakyTlog struct {
	down bool
	rec  tlogRecorder
}

func (f *flakyTlog) Append(ctx context.Context, log string, entry []byte) error {
	if f.down {
		return errTlogDown
	}
	return f.rec.Append(ctx, log, entry)
}

func TestTlogHook_FailedRevocationAppendIsRetried(t *testing.T) {
	fl := &flakyTlog{}
	c := newTlogHookCA(t, fl)
	cert, err := c.SignCSR(context.Background(), tlogCSR(t, "retry.example.com"),
		&SignOptions{TenantID: "acme"})
	require.NoError(t, err)
	fl.rec.logs, fl.rec.entries = nil, nil

	fl.down = true
	var ae *tlog.AppendError
	require.ErrorAs(t, c.Revoke(context.Background(), cert.SerialNumber, 1), &ae)
	revoked, err := c.IsRevoked(cert.SerialNumber)
	require.NoError(t, err)
	require.True(t, revoked, "the revocation stays durable when its log append fails")

	fl.down = false
	require.NoError(t, c.Revoke(context.Background(), cert.SerialNumber, 1))
	require.ErrorIs(t, c.Revoke(context.Background(), cert.SerialNumber, 1), ErrAlreadyRevoked)

	require.Equal(t, []string{tlog.LogRevocation}, fl.rec.logs)
	require.Equal(t, cert.SerialNumber.Text(16), fl.rec.entries[0]["serial"])
}
