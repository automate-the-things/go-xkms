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

package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/acmetestutil"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// localState is the storage block of a client that keeps its state in dir.
func localState(dir string) StorageConfig {
	return StorageConfig{
		Backend: "filesystem",
		Options: map[string]interface{}{"path": dir},
	}
}

// stateConfig is DefaultConfig with its state in a directory of the test's
// own, so no test reads or writes the machine's client state.
func stateConfig(t *testing.T) *Config {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Storage = localState(t.TempDir())
	return cfg
}

// seedIssued records chain, the issued certificate first, as the certificate of
// the spec name, and has cm hold keyPEM as its key when there is one. It stands
// for a request the test does not make.
func seedIssued(t *testing.T, cm *certificateManager, name string, keyPEM []byte, chain ...*x509.Certificate) {
	t.Helper()
	records, err := openIssuedCertificates(cm.config)
	require.NoError(t, err)
	account := cm.config.Certificates[name].Account
	require.NoError(t, records.save(context.Background(), newIssuedCertificateRecord(name, account, chain)))
	require.NoError(t, records.close())
	if keyPEM != nil {
		cm.keys.Store(name, &heldKey{certificate: sha256.Sum256(chain[0].Raw), pem: keyPEM})
	}
}

// unusableState is a storage block whose directory lies below a regular file,
// so the store cannot be opened, whoever runs the test.
func unusableState(t *testing.T) StorageConfig {
	t.Helper()
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	return localState(filepath.Join(file, "state"))
}

// watchedState stands between the client and the stores openStateBackend opens
// for the length of a test. It counts the handles that are open and refuses the
// guarded writes to the issued-certificate records a test wants to fail.
type watchedState struct {
	opened, open     atomic.Int64
	noDelete, noSwap atomic.Bool
	afterClaim       atomic.Pointer[func()]
}

// errRefusedWrite is the answer to a write watchedState refuses.
var errRefusedWrite = errors.New("the store refuses the write")

// watchState puts a watchedState in place until the test ends.
func watchState(t *testing.T) *watchedState {
	t.Helper()
	state := &watchedState{}
	open := openStateBackend
	openStateBackend = func(cfg StorageConfig) (xkmsstorage.Backend, error) {
		backend, err := open(cfg)
		if err != nil {
			return nil, err
		}
		swapper, ok := backend.(xkmsstorage.CompareAndSwapper)
		if !assert.True(t, ok) {
			return nil, errors.Join(errRefusedWrite, backend.Close())
		}
		deleter, ok := backend.(xkmsstorage.CompareAndDeleter)
		if !assert.True(t, ok) {
			return nil, errors.Join(errRefusedWrite, backend.Close())
		}
		state.opened.Add(1)
		state.open.Add(1)
		return &watchedBackend{Backend: backend, swapper: swapper, deleter: deleter, state: state}, nil
	}
	t.Cleanup(func() { openStateBackend = open })
	return state
}

// watchedBackend is one open handle of a watchedState.
type watchedBackend struct {
	xkmsstorage.Backend
	swapper xkmsstorage.CompareAndSwapper
	deleter xkmsstorage.CompareAndDeleter
	state   *watchedState
	closed  sync.Once
}

// Get reads key and then calls afterClaim, once, when it was a claim.
func (b *watchedBackend) Get(ctx context.Context, key string) ([]byte, error) {
	value, err := b.Backend.Get(ctx, key)
	if err == nil && strings.Contains(key, "deployment-claims") {
		if do := b.state.afterClaim.Swap(nil); do != nil {
			(*do)()
		}
	}
	return value, err
}

func (b *watchedBackend) CompareAndSwap(ctx context.Context, key string, expected, value []byte) (bool, []byte, error) {
	if b.state.noSwap.Load() && strings.Contains(key, "issued-certificates") {
		return false, nil, errRefusedWrite
	}
	return b.swapper.CompareAndSwap(ctx, key, expected, value)
}

func (b *watchedBackend) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if b.state.noDelete.Load() && strings.Contains(key, "issued-certificates") {
		return false, errRefusedWrite
	}
	return b.deleter.CompareAndDelete(ctx, key, expected)
}

func (b *watchedBackend) Close() error {
	b.closed.Do(func() { b.state.open.Add(-1) })
	return b.Backend.Close()
}

// testAuthority is the in-process ACME server, issuing a certificate with a
// serial number of its own for the key of each request.
type testAuthority struct {
	*testutil.FakeACMEDirectory
	issued atomic.Int64
	certs  func(csr []byte) ([][]byte, error)
}

// newTestAuthority starts a testAuthority. Its first certificate has the
// serial number 0xa1, the next 0xa2. Each is valid for the given time and is
// served with one intermediate certificate.
func newTestAuthority(t *testing.T, valid time.Duration) *testAuthority {
	t.Helper()
	inter, interKey := selfSignedCert(t, "intermediate.example", 24*time.Hour)
	a := &testAuthority{
		FakeACMEDirectory: testutil.NewFakeACMEDirectory(t, []string{"http-01"}, nil),
	}
	a.certs = func(der []byte) ([][]byte, error) {
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			return nil, err
		}
		leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(0xa0 + a.issued.Add(1)),
			Subject:      csr.Subject,
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(valid),
		}, inter, csr.PublicKey, interKey)
		if err != nil {
			return nil, err
		}
		return [][]byte{leaf, inter.Raw}, nil
	}
	a.SetCertsFromCSR(a.certs)
	return a
}

// ordered reports whether a client has ordered a certificate for a DNS name.
func (a *testAuthority) ordered() bool {
	for _, id := range a.OrderedIdentifiers() {
		if id.Type == "dns" {
			return true
		}
	}
	return false
}

// commandConfig is the configuration a command reads: the account "acct" at
// the authority, the specification "web", and the state in dir. Each command
// gets its own, as each process does.
func commandConfig(a *testAuthority, dir string) *Config {
	cfg := certTestAccountAndSpec(a.DirectoryURL())
	cfg.Storage = localState(dir)
	return cfg
}

// newCommand returns the service of one trusted-acme-client command.
func newCommand(t *testing.T, cfg *Config) *Service {
	t.Helper()
	svc, err := NewService(cfg, testLogger())
	require.NoError(t, err)
	return svc
}

// stateRecords returns every value in the store of cfg by its key, read below
// the client's own code.
func stateRecords(t *testing.T, cfg StorageConfig) map[string][]byte {
	t.Helper()
	backend, err := createStateBackend(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, backend.Close()) }()
	kv, err := kvadapter.New(backend)
	require.NoError(t, err)
	keys, err := kv.List(context.Background(), "")
	require.NoError(t, err)
	values := make(map[string][]byte, len(keys))
	for _, key := range keys {
		values[key], err = kv.Get(context.Background(), key)
		require.NoError(t, err)
	}
	return values
}

// TestCertificateManager_SecondServiceShowsIssuedCertificate: a certificate
// one command issued is shown, chain and times included, by the next.
func TestCertificateManager_SecondServiceShowsIssuedCertificate(t *testing.T) {
	ctx := context.Background()
	authority := newTestAuthority(t, 24*time.Hour)
	dir := t.TempDir()

	issued, err := newCommand(t, commandConfig(authority, dir)).Certificates().Request(ctx, "web")
	require.NoError(t, err)

	info, err := newCommand(t, commandConfig(authority, dir)).Certificates().Show(ctx, "web")
	require.NoError(t, err)
	assert.Equal(t, "web", info.Name)
	assert.Equal(t, "acct", info.Spec.Account)
	assert.Equal(t, "example.com", info.Spec.Subject.CN)
	assert.Equal(t, issued.Certificate.Raw, info.Certificate.Raw)
	assert.Equal(t, issued.CertPEM, info.CertPEM, "the chain is kept as the server sent it")
	assert.True(t, info.IssuedAt.Equal(issued.Certificate.NotBefore))
	assert.True(t, info.ExpiresAt.Equal(issued.Certificate.NotAfter))
	assert.Nil(t, info.DeployedAt)
	assert.Empty(t, info.KeyPEM, "the key stays in the process that made it")
}

// TestCertificateManager_ShowNotIssued: a specification with no record is
// "not issued", and a name in neither place is "not found".
func TestCertificateManager_ShowNotIssued(t *testing.T) {
	ctx := context.Background()
	authority := newTestAuthority(t, 24*time.Hour)
	certs := newCommand(t, commandConfig(authority, t.TempDir())).Certificates()

	_, err := certs.Show(ctx, "web")
	var notIssued ErrNoIssuedCertificate
	require.ErrorAs(t, err, &notIssued)
	assert.Equal(t, "web", notIssued.Name)

	_, err = certs.Show(ctx, "unknown")
	var notFound ErrCertSpecNotFound
	require.ErrorAs(t, err, &notFound)
	assert.Equal(t, "unknown", notFound.Name)
}

// requireStoreError fails unless err is an error that says neither "not
// issued" nor "not found".
func requireStoreError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var notIssued ErrNoIssuedCertificate
	require.NotErrorAs(t, err, &notIssued)
	var notFound ErrCertSpecNotFound
	require.NotErrorAs(t, err, &notFound)
}

// TestCertificateManager_ShowUnreadableStoreIsAnError: a store that does not
// open, and a record that does not decode, are errors of their own for a name
// with a specification and for one without.
func TestCertificateManager_ShowUnreadableStoreIsAnError(t *testing.T) {
	ctx := context.Background()
	authority := newTestAuthority(t, 24*time.Hour)

	t.Run("store does not open", func(t *testing.T) {
		cfg := commandConfig(authority, "")
		cfg.Storage = unusableState(t)
		certs := newCommand(t, cfg).Certificates()
		for _, name := range []string{"web", "unknown"} {
			_, err := certs.Show(ctx, name)
			requireStoreError(t, err)
			requireStoreError(t, certs.Deploy(ctx, name))
			requireStoreError(t, certs.Revoke(ctx, name, 0))
		}
	})

	t.Run("record does not decode", func(t *testing.T) {
		dir := t.TempDir()
		_, err := newCommand(t, commandConfig(authority, dir)).Certificates().Request(ctx, "web")
		require.NoError(t, err)

		backend, err := createStateBackend(localState(dir))
		require.NoError(t, err)
		damaged := 0
		for key := range stateRecords(t, localState(dir)) {
			if strings.Contains(key, "issued-certificates") {
				require.NoError(t, backend.Put(ctx, key, []byte("damaged")))
				damaged++
			}
		}
		require.NoError(t, backend.Close())
		require.Equal(t, 1, damaged, "one record for the one specification")

		_, err = newCommand(t, commandConfig(authority, dir)).Certificates().Show(ctx, "web")
		requireStoreError(t, err)
	})
}

// TestCertificateManager_RenewalReplacesTheRecord: a renewal in a later
// command leaves one record, the new certificate's, and its deploy time is
// not the old one's.
func TestCertificateManager_RenewalReplacesTheRecord(t *testing.T) {
	ctx := context.Background()
	authority := newTestAuthority(t, 24*time.Hour)
	dir, out := t.TempDir(), t.TempDir()

	deployed := commandConfig(authority, dir)
	deployed.Certificates["web"].Deploy = &DeployConfig{
		CertPath: filepath.Join(out, "cert.pem"),
		KeyPath:  filepath.Join(out, "key.pem"),
	}
	first, err := newCommand(t, deployed).Certificates().Request(ctx, "web")
	require.NoError(t, err)
	info, err := newCommand(t, commandConfig(authority, dir)).Certificates().Show(ctx, "web")
	require.NoError(t, err)
	require.Equal(t, first.Certificate.Raw, info.Certificate.Raw)
	require.NotNil(t, info.DeployedAt, "a deployment is recorded")
	records := len(stateRecords(t, localState(dir)))

	second, err := newCommand(t, commandConfig(authority, dir)).Certificates().Renew(ctx, "web")
	require.NoError(t, err)
	require.NotEqual(t, first.Certificate.SerialNumber, second.Certificate.SerialNumber)

	info, err = newCommand(t, commandConfig(authority, dir)).Certificates().Show(ctx, "web")
	require.NoError(t, err)
	assert.Equal(t, second.Certificate.Raw, info.Certificate.Raw)
	assert.Nil(t, info.DeployedAt, "the new certificate was not deployed")

	issued := 0
	for key := range stateRecords(t, localState(dir)) {
		if strings.Contains(key, "issued-certificates") {
			issued++
		}
	}
	assert.Equal(t, 1, issued, "the renewal replaces the record")
	assert.Greater(t, records, 0)
}

// TestCertificateManager_RecordsOfTwoTenantsAreSeparate: two tenants and the
// client without one keep a record each for the same name in one directory,
// a tenant's below its own prefix.
func TestCertificateManager_RecordsOfTwoTenantsAreSeparate(t *testing.T) {
	ctx := context.Background()
	authority := newTestAuthority(t, 24*time.Hour)
	dir := t.TempDir()
	command := func(tenant string) CertificateManager {
		cfg := commandConfig(authority, dir)
		cfg.TenantID = tenant
		return newCommand(t, cfg).Certificates()
	}

	serials := map[string]*big.Int{}
	for _, tenant := range []string{"", "alpha"} {
		result, err := command(tenant).Request(ctx, "web")
		require.NoError(t, err)
		serials[tenant] = result.Certificate.SerialNumber

		_, err = command("beta").Show(ctx, "web")
		var notIssued ErrNoIssuedCertificate
		require.ErrorAs(t, err, &notIssued, "beta has issued nothing")
	}
	result, err := command("beta").Request(ctx, "web")
	require.NoError(t, err)
	serials["beta"] = result.Certificate.SerialNumber

	for tenant, serial := range serials {
		info, err := command(tenant).Show(ctx, "web")
		require.NoError(t, err)
		assert.Equal(t, serial, info.Certificate.SerialNumber, "tenant %q", tenant)
	}

	below := map[string]int{}
	for key := range stateRecords(t, localState(dir)) {
		if !strings.Contains(key, "issued-certificates") {
			continue
		}
		for _, tenant := range []string{"alpha", "beta"} {
			if strings.HasPrefix(key, "acme/tenants/"+tenant+"/") {
				below[tenant]++
			}
		}
	}
	assert.Equal(t, map[string]int{"alpha": 1, "beta": 1}, below)
}

// TestCertificateManager_RecordHoldsNoPrivateKey: neither a file of the state
// directory nor a value in the store holds the certificate's private key, in
// DER, PEM, base64 or hexadecimal, nor the private number alone.
func TestCertificateManager_RecordHoldsNoPrivateKey(t *testing.T) {
	ctx := context.Background()
	authority := newTestAuthority(t, 24*time.Hour)
	dir := t.TempDir()

	result, err := newCommand(t, commandConfig(authority, dir)).Certificates().Request(ctx, "web")
	require.NoError(t, err)
	block, _ := pem.Decode(result.KeyPEM)
	require.NotNil(t, block)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	private, err := key.(*ecdsa.PrivateKey).Bytes()
	require.NoError(t, err)

	var secrets [][]byte
	for _, secret := range [][]byte{block.Bytes, private} {
		secrets = append(secrets, secret,
			[]byte(base64.StdEncoding.EncodeToString(secret)),
			[]byte(base64.RawURLEncoding.EncodeToString(secret)),
			[]byte(hex.EncodeToString(secret)))
	}
	secrets = append(secrets, []byte("PRIVATE KEY"),
		[]byte(base64.StdEncoding.EncodeToString(result.KeyPEM)))

	held := stateRecords(t, localState(dir))
	records := 0
	for name := range held {
		if strings.Contains(name, "issued-certificates") {
			records++
		}
	}
	require.Equal(t, 1, records, "the record that is checked is there")
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		held["file "+path], err = os.ReadFile(path)
		return err
	}))
	for name, value := range held {
		for _, secret := range secrets {
			assert.False(t, bytes.Contains(value, secret), "%s holds the private key", name)
		}
	}
}

// TestCertificateManager_RefusesAKeyStoreItCannotUse: a key store the client
// has no backend for, or none at all, is refused before anything is ordered.
func TestCertificateManager_RefusesAKeyStoreItCannotUse(t *testing.T) {
	authority := newTestAuthority(t, 24*time.Hour)
	for _, store := range []string{"tpm2", "pkcs11", "awskms", "", "no-such-store"} {
		t.Run("store "+store, func(t *testing.T) {
			cfg := commandConfig(authority, t.TempDir())
			cfg.Certificates["web"].Key.Store = store

			_, err := newCommand(t, cfg).Certificates().Request(context.Background(), "web")
			var invalid ErrInvalidCertSpec
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, "web", invalid.Name)
			assert.Contains(t, invalid.Reason, "key store")
			assert.False(t, authority.ordered(), "nothing is ordered")
		})
	}
}

// renewed sets the specification "web" of cfg to be renewed daysBefore days
// before its certificate expires.
func renewed(cfg *Config, daysBefore int) *Config {
	cfg.Certificates["web"].Renewal = &CertRenewalConfig{Auto: true, DaysBefore: daysBefore}
	return cfg
}

// TestRenewalOrchestrator_SecondServiceDoesNotReorder: the renewal service of
// a new process finds the certificate an earlier one issued and orders
// nothing until the certificate is due.
func TestRenewalOrchestrator_SecondServiceDoesNotReorder(t *testing.T) {
	ctx := context.Background()
	authority := newTestAuthority(t, 60*24*time.Hour)
	dir := t.TempDir()
	check := func(daysBefore int) []RenewalResult {
		svc := newCommand(t, renewed(commandConfig(authority, dir), daysBefore))
		return NewRenewalOrchestrator(svc.config, svc.Certificates(), testLogger()).CheckAndRenew(ctx)
	}

	first := check(30)
	require.Len(t, first, 1)
	require.NoError(t, first[0].Error)
	require.True(t, first[0].Renewed)

	assert.Empty(t, check(30), "the certificate is not due")
	assert.Equal(t, int64(1), authority.issued.Load())

	due := check(90)
	require.Len(t, due, 1)
	require.NoError(t, due[0].Error)
	assert.Equal(t, int64(2), authority.issued.Load(), "a due certificate is renewed")
}

// TestRenewalOrchestrator_UnreadableStoreOrdersNothing: when the record cannot
// be read, the renewal service reports that and spends no order. The account
// has a store of its own here, so only the record stands in the way.
func TestRenewalOrchestrator_UnreadableStoreOrdersNothing(t *testing.T) {
	authority := newTestAuthority(t, 24*time.Hour)
	cfg := renewed(commandConfig(authority, ""), 30)
	cfg.Storage = unusableState(t)
	ro := NewRenewalOrchestrator(cfg, newCertTestManager(t, cfg), testLogger())

	results := ro.CheckAndRenew(context.Background())
	assert.False(t, authority.ordered(), "nothing is ordered")
	require.Len(t, results, 1)
	assert.Equal(t, "web", results[0].Name)
	assert.False(t, results[0].Renewed)
	requireStoreError(t, results[0].Error)
}

// deployedPair fails unless the files of deploy hold the certificate want and
// the key that matches it.
func deployedPair(t *testing.T, deploy *DeployConfig, want *x509.Certificate) {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(deploy.CertPath, deploy.KeyPath)
	require.NoError(t, err)
	assert.Equal(t, want.Raw, pair.Certificate[0])
}

// TestRenewalOrchestrator_FinishesAFailedDeployment: a certificate that was
// recorded and not deployed is not taken for done. The process that holds its
// key deploys it again and orders nothing; a new one orders a replacement.
func TestRenewalOrchestrator_FinishesAFailedDeployment(t *testing.T) {
	ctx := context.Background()
	for _, restarted := range []bool{false, true} {
		t.Run("restarted "+strconv.FormatBool(restarted), func(t *testing.T) {
			authority := newTestAuthority(t, 60*24*time.Hour)
			dir, out := t.TempDir(), t.TempDir()
			// A regular file in the place of the target directory fails the
			// deployment, whoever runs the test.
			target := filepath.Join(out, "tls")
			require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
			deploy := &DeployConfig{
				CertPath: filepath.Join(target, "cert.pem"),
				KeyPath:  filepath.Join(target, "key.pem"),
			}
			service := func() *RenewalOrchestrator {
				cfg := renewed(commandConfig(authority, dir), 30)
				cfg.Certificates["web"].Deploy = deploy
				return NewRenewalOrchestrator(cfg, newCommand(t, cfg).Certificates(), testLogger())
			}

			ro := service()
			first := ro.CheckAndRenew(ctx)
			require.Len(t, first, 1)
			var failed ErrDeployFailed
			require.ErrorAs(t, first[0].Error, &failed)
			info, err := ro.certificates.Show(ctx, "web")
			require.NoError(t, err)
			require.Nil(t, info.DeployedAt)

			orders := int64(1)
			if restarted {
				ro = service()
				orders = 2
			} else {
				again := ro.CheckAndRenew(ctx)
				require.Len(t, again, 1)
				require.ErrorAs(t, again[0].Error, &failed, "a deployment that fails again is reported")
			}
			require.NoError(t, os.Remove(target))

			second := ro.CheckAndRenew(ctx)
			require.Len(t, second, 1)
			require.NoError(t, second[0].Error)
			assert.Equal(t, restarted, second[0].Renewed)
			assert.Equal(t, orders, authority.issued.Load())

			info, err = ro.certificates.Show(ctx, "web")
			require.NoError(t, err)
			require.NotNil(t, info.DeployedAt)
			deployedPair(t, deploy, info.Certificate)
			assert.Empty(t, service().CheckAndRenew(ctx), "a deployed certificate is left alone")
			assert.Equal(t, orders, authority.issued.Load())
		})
	}
}

// failedHook runs the renewal service of one process whose deployment writes
// both files and then fails in the post hook. It returns the configuration of
// the next process, whose hook adds a line to the file runs and fails while
// there is no file at repaired.
func failedHook(t *testing.T, a *testAuthority) (next func() *Config, runs, repaired string) {
	t.Helper()
	dir, out, signals := t.TempDir(), t.TempDir(), t.TempDir()
	runs, repaired = filepath.Join(signals, "runs"), filepath.Join(signals, "repaired")
	hook := "echo run >> '" + runs + "'; test -e '" + repaired + "'"
	next = func() *Config {
		return renewed(deployedInto(commandConfig(a, dir), out, hook), 30)
	}
	results := orchestratorOf(t, next()).CheckAndRenew(context.Background())
	require.Len(t, results, 1)
	var failed ErrPostHookFailed
	require.ErrorAs(t, results[0].Error, &failed)
	require.NoError(t, os.Remove(runs))
	return next, runs, repaired
}

// TestRenewalOrchestrator_RunsAFailedPostHookAgain: when the certificate and
// its key were written and the post hook failed, a new process runs the hook
// again and orders nothing, also while the hook goes on failing.
func TestRenewalOrchestrator_RunsAFailedPostHookAgain(t *testing.T) {
	ctx := context.Background()
	a := newTestAuthority(t, 60*24*time.Hour)
	next, runs, repaired := failedHook(t, a)

	results := orchestratorOf(t, next()).CheckAndRenew(ctx)
	require.Len(t, results, 1)
	var failed ErrPostHookFailed
	require.ErrorAs(t, results[0].Error, &failed)
	assert.Equal(t, int64(1), a.issued.Load(), "a hook that fails again costs no certificate")

	require.NoError(t, os.Remove(runs))
	require.NoError(t, os.WriteFile(repaired, nil, 0o600))
	ro := orchestratorOf(t, next())
	results = ro.CheckAndRenew(ctx)
	require.Len(t, results, 1)
	require.NoError(t, results[0].Error)
	assert.False(t, results[0].Renewed)
	ran, err := os.ReadFile(runs)
	require.NoError(t, err)
	assert.Equal(t, "run\n", string(ran), "the hook runs once")

	info, err := ro.certificates.Show(ctx, "web")
	require.NoError(t, err)
	require.NotNil(t, info.DeployedAt, "the deployment is recorded")
	deployedPair(t, ro.config.Certificates["web"].Deploy, info.Certificate)
	assert.Empty(t, orchestratorOf(t, next()).CheckAndRenew(ctx))
	assert.Equal(t, int64(1), a.issued.Load(), "nothing is ordered")
}

// TestRenewalOrchestrator_OrdersWhenTheFilesAreNotThePair: files that are not
// the recorded certificate and its key, or a key others could read, do not
// finish a deployment. A replacement is ordered.
func TestRenewalOrchestrator_OrdersWhenTheFilesAreNotThePair(t *testing.T) {
	ctx := context.Background()
	foreignKey, err := encodeKeyPEM(otherKey(t))
	require.NoError(t, err)
	for name, change := range map[string]func(*DeployConfig) error{
		"another certificate": func(d *DeployConfig) error {
			return os.WriteFile(d.CertPath, encodeCertPEM(certWithSerial(t, "example.com", 0xa1)), 0o600)
		},
		"another key":          func(d *DeployConfig) error { return os.WriteFile(d.KeyPath, foreignKey, 0o600) },
		"no PEM in the key":    func(d *DeployConfig) error { return os.WriteFile(d.KeyPath, []byte("x"), 0o600) },
		"no key file":          func(d *DeployConfig) error { return os.Remove(d.KeyPath) },
		"a key open to others": func(d *DeployConfig) error { return os.Chmod(d.KeyPath, 0o644) },
		"a key too large":      func(d *DeployConfig) error { return os.Truncate(d.KeyPath, maxDeployedFile+1) },
		"no certificate file":  func(d *DeployConfig) error { return os.Remove(d.CertPath) },
	} {
		t.Run(name, func(t *testing.T) {
			a := newTestAuthority(t, 60*24*time.Hour)
			next, _, repaired := failedHook(t, a)
			require.NoError(t, os.WriteFile(repaired, nil, 0o600))
			ro := orchestratorOf(t, next())
			deploy := ro.config.Certificates["web"].Deploy
			require.NoError(t, change(deploy))

			results := ro.CheckAndRenew(ctx)
			require.Len(t, results, 1)
			require.NoError(t, results[0].Error)
			assert.True(t, results[0].Renewed)
			assert.Equal(t, int64(2), a.issued.Load())
			info, err := ro.certificates.Show(ctx, "web")
			require.NoError(t, err)
			deployedPair(t, deploy, info.Certificate)
		})
	}
}

// TestCertificateManager_RevokeRetriesTheCleanup: when the server revoked the
// certificate and the record could not be deleted, the error says both. A later
// call that the server answers with alreadyRevoked deletes the record, also
// after the specification was removed. Any other refusal leaves it.
func TestCertificateManager_RevokeRetriesTheCleanup(t *testing.T) {
	ctx := context.Background()
	a := newTestAuthority(t, 24*time.Hour)
	cfg := commandConfig(a, t.TempDir())
	usable, broken := cfg.Storage, unusableState(t)

	refusal := ""
	serve := a.Config.Handler
	a.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/revoke-cert" {
			serve.ServeHTTP(w, r)
			return
		}
		if refusal == "" {
			cfg.Storage = broken // the store breaks once the server has revoked
			serve.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:` + refusal + `","detail":"refused"}`))
	})

	cm := newCertTestManager(t, cfg)
	_, err := cm.Request(ctx, "web")
	require.NoError(t, err)

	err = cm.Revoke(ctx, "web", 0)
	requireStoreError(t, err)
	assert.ErrorContains(t, err, `certificate "web" with serial number a1 is revoked, but its record was not deleted`)

	cfg.Storage = usable
	leaseEnds(t, cfg) // the broken store kept the claim from being given up
	refusal = "unauthorized"
	err = cm.Revoke(ctx, "web", 0)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "is revoked")
	_, err = cm.Show(ctx, "web")
	require.NoError(t, err, "the record stays after another refusal")

	delete(cfg.Certificates, "web")
	refusal = "alreadyRevoked"
	require.NoError(t, cm.Revoke(ctx, "web", 0))
	_, err = cm.Show(ctx, "web")
	var notFound ErrCertSpecNotFound
	require.ErrorAs(t, err, &notFound, "the record is deleted")
}

// TestCertificateManager_StoreIsNotHeldOpenDuringTheOrder: no handle of the
// issued-certificate records is open while the server works on the order. The
// store is opened again for the new record, and when that fails the error gives
// the serial number of the certificate the server issued.
func TestCertificateManager_StoreIsNotHeldOpenDuringTheOrder(t *testing.T) {
	a := newTestAuthority(t, 24*time.Hour)
	cfg := commandConfig(a, t.TempDir())
	broken := unusableState(t)
	state := watchState(t)
	issue := a.certs
	a.SetCertsFromCSR(func(csr []byte) ([][]byte, error) {
		assert.Positive(t, state.opened.Load(), "the record was read before the order")
		assert.Zero(t, state.open.Load(), "a handle is open during the order")
		cfg.Storage = broken
		return issue(csr)
	})

	result, err := newCertTestManager(t, cfg).Request(context.Background(), "web")
	require.Nil(t, result)
	requireStoreError(t, err)
	assert.ErrorContains(t, err, "serial number a1,")
	assert.Equal(t, int64(1), a.issued.Load())
}

// onRevocation runs do for each revocation request, before a serves it.
func (a *testAuthority) onRevocation(do func()) {
	serve := a.Config.Handler
	a.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/revoke-cert" {
			do()
		}
		serve.ServeHTTP(w, r)
	})
}

// TestCertificateManager_RevokeDeletesOnlyTheRevokedCertificate: a write that
// comes between the read of the record and its deletion does not save the
// record of the revoked certificate, and a certificate issued in between keeps
// its record and its key.
func TestCertificateManager_RevokeDeletesOnlyTheRevokedCertificate(t *testing.T) {
	ctx := context.Background()

	t.Run("deployed in between", func(t *testing.T) {
		a := newTestAuthority(t, 24*time.Hour)
		cfg := commandConfig(a, t.TempDir())
		cm := newCertTestManager(t, cfg)
		_, err := cm.Request(ctx, "web")
		require.NoError(t, err)
		a.onRevocation(func() {
			records, err := openIssuedCertificates(cfg)
			if !assert.NoError(t, err) {
				return
			}
			stored, err := records.load(ctx, "web")
			assert.NoError(t, err)
			marked, err := records.markDeployed(ctx, stored, time.Now())
			assert.NoError(t, err)
			assert.True(t, marked)
			assert.NoError(t, records.close())
		})

		require.NoError(t, cm.Revoke(ctx, "web", 0))
		_, err = cm.Show(ctx, "web")
		var notIssued ErrNoIssuedCertificate
		require.ErrorAs(t, err, &notIssued, "the record of the revoked certificate is deleted")
	})

	t.Run("replaced in between", func(t *testing.T) {
		a := newTestAuthority(t, 24*time.Hour)
		cfg := commandConfig(a, t.TempDir())
		cm := newCertTestManager(t, cfg)
		revoked, err := cm.Request(ctx, "web")
		require.NoError(t, err)
		// A writer that takes no claim, as an older version is.
		replacement := &CertResult{Certificate: certWithSerial(t, "web.example", 0xb1), KeyPEM: otherKeyPEM(t)}
		a.onRevocation(func() {
			seedIssued(t, cm.(*certificateManager), "web", replacement.KeyPEM, replacement.Certificate)
		})

		require.NoError(t, cm.Revoke(ctx, "web", 0))
		info, err := cm.Show(ctx, "web")
		require.NoError(t, err, "the replacement keeps its record")
		require.NotNil(t, replacement)
		assert.NotEqual(t, revoked.Certificate.Raw, info.Certificate.Raw)
		assert.Equal(t, replacement.Certificate.Raw, info.Certificate.Raw)
		assert.Equal(t, replacement.KeyPEM, info.KeyPEM, "the replacement keeps its key")
	})
}

// TestIssuedCertificates_ChangeIsBounded verifies that a record that others
// write to at every attempt is an error after a fixed number of attempts.
func TestIssuedCertificates_ChangeIsBounded(t *testing.T) {
	ctx := context.Background()
	records := openRecords(t, stateConfig(t))
	rec := newIssuedCertificateRecord("web", "acct", []*x509.Certificate{certWithSerial(t, "web.example", 1)})
	require.NoError(t, records.save(ctx, rec))

	attempts := 0
	err := records.whileIssued(ctx, rec, func(context.Context, *issuedCertificateRecord) (bool, error) {
		attempts++
		return false, nil
	})
	require.ErrorIs(t, err, errRecordKeepsChanging)
	assert.Equal(t, recordAttempts, attempts)
}

// TestRenewalOrchestrator_DoesNotDeployARevokedCertificate: a certificate that
// was revoked while its record could not be deleted is not put on disk by a
// later check, of the process that revoked it or of another. A store that
// refuses the mark too leaves that to the process that revoked it.
func TestRenewalOrchestrator_DoesNotDeployARevokedCertificate(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name              string
		unmarked, restart bool
	}{
		{name: "same process"},
		{name: "same process, no mark", unmarked: true},
		{name: "another process", restart: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			state := watchState(t)
			a := newTestAuthority(t, 60*24*time.Hour)
			dir, out := t.TempDir(), t.TempDir()
			// The process deploys nothing before the revocation.
			cfg := renewed(commandConfig(a, dir), 30)
			cm := newCertTestManager(t, cfg)
			revoked, err := cm.Request(ctx, "web")
			require.NoError(t, err)
			deployedInto(cfg, out, "")

			state.noDelete.Store(true)
			var first sync.Once
			a.onRevocation(func() { first.Do(func() { state.noSwap.Store(tt.unmarked) }) })
			err = cm.Revoke(ctx, "web", 0)
			require.ErrorIs(t, err, errRefusedWrite)
			assert.ErrorContains(t, err, "serial number a1 is revoked, but its record was not deleted")
			if tt.unmarked {
				assert.ErrorContains(t, err, "cannot mark the record")
			}
			state.noSwap.Store(false)

			info, err := cm.Show(ctx, "web")
			require.NoError(t, err)
			require.Equal(t, revoked.Certificate.Raw, info.Certificate.Raw, "the record is still there")
			assert.Empty(t, info.KeyPEM, "its key is dropped")
			err = cm.Deploy(ctx, "web")
			if tt.unmarked {
				var pending pendingRevocationError
				require.ErrorAs(t, err, &pending)
			} else {
				var refused revokedCertificateError
				require.ErrorAs(t, err, &refused)
			}
			entries, err := os.ReadDir(out)
			require.NoError(t, err)
			require.Empty(t, entries)

			if tt.restart {
				cm = newCertTestManager(t, cfg)
			}
			results := NewRenewalOrchestrator(cfg, cm, testLogger()).CheckAndRenew(ctx)
			require.Len(t, results, 1)
			require.NoError(t, results[0].Error)
			assert.True(t, results[0].Renewed)
			info, err = cm.Show(ctx, "web")
			require.NoError(t, err)
			assert.Equal(t, int64(0xa2), info.Certificate.SerialNumber.Int64())
			deployedPair(t, cfg.Certificates["web"].Deploy, info.Certificate)
		})
	}
}

// TestRenewalOrchestrator_ReplacesADeployedCertificateThatIsRevoked: the deploy
// time of a revoked certificate does not make it one that is up to date.
func TestRenewalOrchestrator_ReplacesADeployedCertificateThatIsRevoked(t *testing.T) {
	ctx := context.Background()
	state := watchState(t)
	a := newTestAuthority(t, 60*24*time.Hour)
	cfg := renewed(deployedInto(commandConfig(a, t.TempDir()), t.TempDir(), ""), 30)
	cm := newCertTestManager(t, cfg)
	_, err := cm.Request(ctx, "web")
	require.NoError(t, err)
	state.noDelete.Store(true)
	require.ErrorIs(t, cm.Revoke(ctx, "web", 0), errRefusedWrite)

	results := NewRenewalOrchestrator(cfg, newCertTestManager(t, cfg), testLogger()).CheckAndRenew(ctx)
	require.Len(t, results, 1)
	require.NoError(t, results[0].Error)
	assert.True(t, results[0].Renewed)
	assert.Equal(t, int64(2), a.issued.Load())
}

// TestCertificateManager_RevokeAgainCleansUpAMarkedRecord: the second call for
// a marked record deletes it without a request to the server. When a replacement
// was issued since, the mark is gone with the old record, and the call revokes
// the replacement.
func TestCertificateManager_RevokeAgainCleansUpAMarkedRecord(t *testing.T) {
	ctx := context.Background()
	for _, replaced := range []bool{false, true} {
		t.Run("replaced "+strconv.FormatBool(replaced), func(t *testing.T) {
			state := watchState(t)
			a := newTestAuthority(t, 24*time.Hour)
			cfg := commandConfig(a, t.TempDir())
			var revocations atomic.Int64
			a.onRevocation(func() { revocations.Add(1) })
			_, err := newCertTestManager(t, cfg).Request(ctx, "web")
			require.NoError(t, err)

			state.noDelete.Store(true)
			require.ErrorIs(t, withAccount(t, newCertTestManager(t, cfg)).Revoke(ctx, "web", 0), errRefusedWrite)
			require.ErrorIs(t, withAccount(t, newCertTestManager(t, cfg)).Revoke(ctx, "web", 0), errRefusedWrite)
			state.noDelete.Store(false)
			require.Equal(t, int64(1), revocations.Load())

			want := int64(1)
			if replaced {
				want = 2
				_, err = newCertTestManager(t, cfg).Request(ctx, "web")
				require.NoError(t, err)
			}
			cm := withAccount(t, newCertTestManager(t, cfg))
			require.NoError(t, cm.Revoke(ctx, "web", 0))
			assert.Equal(t, want, revocations.Load())
			_, err = cm.Show(ctx, "web")
			var notIssued ErrNoIssuedCertificate
			require.ErrorAs(t, err, &notIssued, "the record is deleted")
		})
	}
}

// TestCertificateManager_DeployInALaterServiceWritesNothing: the key ended
// with the process that made it, so a later deployment fails and leaves the
// target files as they are.
func TestCertificateManager_DeployInALaterServiceWritesNothing(t *testing.T) {
	ctx := context.Background()
	authority := newTestAuthority(t, 24*time.Hour)
	dir, out := t.TempDir(), t.TempDir()
	_, err := newCommand(t, commandConfig(authority, dir)).Certificates().Request(ctx, "web")
	require.NoError(t, err)

	cfg := commandConfig(authority, dir)
	cfg.Certificates["web"].Deploy = &DeployConfig{
		CertPath: filepath.Join(out, "cert.pem"),
		KeyPath:  filepath.Join(out, "key.pem"),
	}
	certs := newCommand(t, cfg).Certificates()
	err = certs.Deploy(ctx, "web")
	var failed ErrDeployFailed
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, "web", failed.CertName)
	assert.Contains(t, err.Error(), "key")

	entries, err := os.ReadDir(out)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing is written")
	info, err := certs.Show(ctx, "web")
	require.NoError(t, err)
	assert.Nil(t, info.DeployedAt)
}

// TestCertificateManager_ShowsARecordWithoutItsSpecification: a certificate
// stays visible after its specification was removed or given to another
// account.
func TestCertificateManager_ShowsARecordWithoutItsSpecification(t *testing.T) {
	ctx := context.Background()
	authority := newTestAuthority(t, 24*time.Hour)
	dir := t.TempDir()
	issuing := commandConfig(authority, dir)
	issuing.Certificates["web"].SANs.DNS = []string{"example.com"}
	issued, err := newCommand(t, issuing).Certificates().Request(ctx, "web")
	require.NoError(t, err)

	removed := commandConfig(authority, dir)
	delete(removed.Certificates, "web")
	info, err := newCommand(t, removed).Certificates().Show(ctx, "web")
	require.NoError(t, err)
	assert.Equal(t, issued.Certificate.Raw, info.Certificate.Raw)
	require.NotNil(t, info.Spec)
	assert.Equal(t, "acct", info.Spec.Account)
	assert.Equal(t, "example.com", info.Spec.Subject.CN)
	assert.Equal(t, []string{"example.com"}, info.Spec.SANs.DNS)

	moved := commandConfig(authority, dir)
	moved.Certificates["web"].Account = "other"
	info, err = newCommand(t, moved).Certificates().Show(ctx, "web")
	require.NoError(t, err)
	assert.Equal(t, "acct", info.Spec.Account, "the account the certificate was issued under")
	assert.Equal(t, "other", moved.Certificates["web"].Account, "the configuration is not changed")
}

// otherKey returns a key that belongs to no certificate of the test.
func otherKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// certWithSerial returns a self-signed certificate for cn with the serial
// number.
func certWithSerial(t *testing.T, cn string, serial int64) *x509.Certificate {
	t.Helper()
	key := otherKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// openRecords opens the records of cfg for the length of the test.
func openRecords(t *testing.T, cfg *Config) *issuedCertificateStore {
	t.Helper()
	records, err := openIssuedCertificates(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, records.close()) })
	return records
}

// TestCertificateManager_UnrecordedCertificateNamesItsSerial verifies that a
// store that breaks between the order and the record fails the request, and
// that the error gives the serial number of the certificate the server issued.
func TestCertificateManager_UnrecordedCertificateNamesItsSerial(t *testing.T) {
	a := newTestAuthority(t, 24*time.Hour)
	dir := filepath.Join(t.TempDir(), "state")
	cfg := certTestAccountAndSpec(a.DirectoryURL())
	cfg.Storage = localState(dir)

	issue := a.certs
	a.SetCertsFromCSR(func(csr []byte) ([][]byte, error) {
		// A regular file in the directory's place refuses every write, also
		// those of root.
		if err := os.RemoveAll(dir); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dir, []byte("x"), 0o600); err != nil {
			return nil, err
		}
		return issue(csr)
	})

	cm := newCertTestManager(t, cfg)
	result, err := cm.Request(context.Background(), "web")
	require.Nil(t, result)
	requireStoreError(t, err)
	assert.ErrorContains(t, err, "serial number a1,")
	assert.ErrorContains(t, err, `"web"`)
	assert.Equal(t, int64(1), a.issued.Load())
}

// TestIssuedCertificates_NaturalKeyIsChecked verifies that a record is neither
// written over the record of another name nor read from it.
func TestIssuedCertificates_NaturalKeyIsChecked(t *testing.T) {
	ctx := context.Background()
	cfg := stateConfig(t)
	records := openRecords(t, cfg)
	web := newIssuedCertificateRecord("web", "acct", []*x509.Certificate{certWithSerial(t, "web.example", 1)})
	mail := newIssuedCertificateRecord("mail", "acct", []*x509.Certificate{certWithSerial(t, "mail.example", 2)})
	require.NoError(t, records.save(ctx, web))
	require.NoError(t, records.save(ctx, mail))
	require.NotEqual(t, web.ID, mail.ID)

	misplaced := *mail
	misplaced.ID = web.ID
	require.NoError(t, records.save(ctx, &misplaced))
	assert.Equal(t, mail.ID, misplaced.ID)
	stored, err := records.load(ctx, "web")
	require.NoError(t, err)
	assert.Equal(t, web.Certificate, stored.Certificate)

	// Another program puts mail's record in the place of web's.
	backend, err := createStateBackend(cfg.Storage)
	require.NoError(t, err)
	kv, err := kvadapter.New(backend)
	require.NoError(t, err)
	key := func(rec *issuedCertificateRecord) string {
		return issuedCertificatesEntity + "/" + strconv.FormatUint(rec.ID, 10)
	}
	value, err := kv.Get(ctx, key(mail))
	require.NoError(t, err)
	require.NoError(t, kv.Put(ctx, key(web), value))
	require.NoError(t, backend.Close())

	var mismatch qrdbsdk.NaturalKeyMismatchError
	_, err = records.load(ctx, "web")
	require.ErrorAs(t, err, &mismatch)
	require.ErrorContains(t, records.save(ctx, web), "already in use by a different entity")
	cfg.Certificates["web"] = testCertSpec("acct")
	_, err = testCertificateManager(cfg).Show(ctx, "web")
	requireStoreError(t, err)
}

// TestIssuedCertificates_LeaveAReplacedRecord verifies that neither the deploy
// time nor the deletion of a record that was read reaches the record another
// process has written in its place.
func TestIssuedCertificates_LeaveAReplacedRecord(t *testing.T) {
	ctx := context.Background()
	records := openRecords(t, stateConfig(t))
	first := []*x509.Certificate{certWithSerial(t, "web.example", 1)}
	second := []*x509.Certificate{certWithSerial(t, "web.example", 2)}

	require.NoError(t, records.save(ctx, newIssuedCertificateRecord("web", "acct", first)))
	read, err := records.load(ctx, "web")
	require.NoError(t, err)
	require.NoError(t, records.save(ctx, newIssuedCertificateRecord("web", "acct", second)))

	marked, err := records.markDeployed(ctx, read, time.Now())
	require.NoError(t, err)
	assert.False(t, marked)
	require.NoError(t, records.remove(ctx, read))

	stored, err := records.load(ctx, "web")
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, second[0].Raw, stored.Certificate)
	assert.Nil(t, stored.DeployedAt)

	marked, err = records.markDeployed(ctx, stored, time.Now())
	require.NoError(t, err)
	assert.True(t, marked)
	stored, err = records.load(ctx, "web")
	require.NoError(t, err)
	require.NotNil(t, stored.DeployedAt)
	require.NoError(t, records.remove(ctx, stored))
	stored, err = records.load(ctx, "web")
	require.NoError(t, err)
	assert.Nil(t, stored)
}

// TestIssuedCertificates_RecordThatDoesNotDecode verifies that a record without
// a readable certificate is an error and not a certificate that was not issued.
func TestIssuedCertificates_RecordThatDoesNotDecode(t *testing.T) {
	for name, der := range map[string][]byte{"none": nil, "damaged": []byte("x")} {
		t.Run(name, func(t *testing.T) {
			cfg := stateConfig(t)
			cfg.Certificates["web"] = testCertSpec("acct")
			records := openRecords(t, cfg)
			require.NoError(t, records.save(context.Background(), &issuedCertificateRecord{Name: "web", Certificate: der}))

			_, err := testCertificateManager(cfg).Show(context.Background(), "web")
			requireStoreError(t, err)
		})
	}
}

// TestCertificateManager_UnreadableStoreCostsNoCertificate verifies that a
// request does not reach the server when its certificate could not be recorded.
func TestCertificateManager_UnreadableStoreCostsNoCertificate(t *testing.T) {
	a := newTestAuthority(t, 24*time.Hour)
	cfg := certTestAccountAndSpec(a.DirectoryURL())
	cfg.Storage = unusableState(t)

	_, err := newCertTestManager(t, cfg).Request(context.Background(), "web")
	requireStoreError(t, err)
	assert.Zero(t, a.issued.Load())
}

// TestCertificateManager_InvalidTenantIsAnError verifies that a tenant ID that
// would leave the tenant's prefix opens no records.
func TestCertificateManager_InvalidTenantIsAnError(t *testing.T) {
	cfg := stateConfig(t)
	cfg.TenantID = "../other"
	cfg.Certificates["web"] = testCertSpec("acct")

	_, err := testCertificateManager(cfg).Show(context.Background(), "web")
	requireStoreError(t, err)
}

// deployedInto gives the specification "web" of cfg a deploy section with its
// files in out and the post hook.
func deployedInto(cfg *Config, out, hook string) *Config {
	cfg.Certificates["web"].Deploy = &DeployConfig{
		CertPath: filepath.Join(out, "cert.pem"),
		KeyPath:  filepath.Join(out, "key.pem"),
		PostHook: hook,
	}
	return cfg
}

// orchestratorOf returns the renewal service of a new process with cfg.
func orchestratorOf(t *testing.T, cfg *Config) *RenewalOrchestrator {
	t.Helper()
	return NewRenewalOrchestrator(cfg, newCommand(t, cfg).Certificates(), testLogger())
}

// exists reports whether there is a file at path.
func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// TestRenewalOrchestrator_LeavesADeploymentInProgressAlone: while one process
// is inside its post hook, the check of another orders nothing and writes no
// file, and a deployment asked for by name is refused.
func TestRenewalOrchestrator_LeavesADeploymentInProgressAlone(t *testing.T) {
	ctx := context.Background()
	authority := newTestAuthority(t, 60*24*time.Hour)
	dir, out, signals := t.TempDir(), t.TempDir(), t.TempDir()
	started, finish := filepath.Join(signals, "started"), filepath.Join(signals, "finish")
	hook := "touch '" + started + "'; while [ ! -e '" + finish + "' ]; do sleep 0.02; done"

	first := orchestratorOf(t, renewed(deployedInto(commandConfig(authority, dir), out, hook), 30))
	done := make(chan []RenewalResult, 1)
	go func() { done <- first.CheckAndRenew(ctx) }()
	t.Cleanup(func() { _ = os.WriteFile(finish, nil, 0o600) })
	require.Eventually(t, func() bool { return exists(started) }, time.Minute, 10*time.Millisecond)

	elsewhere := t.TempDir()
	second := orchestratorOf(t, renewed(deployedInto(commandConfig(authority, dir), elsewhere, ""), 30))
	assert.Empty(t, second.CheckAndRenew(ctx))
	var busy deploymentClaimedError
	require.ErrorAs(t, second.certificates.Deploy(ctx, "web"), &busy)
	_, err := second.certificates.Request(ctx, "web")
	require.ErrorAs(t, err, &busy)
	assert.Equal(t, int64(1), authority.issued.Load(), "the second process orders nothing")
	entries, err := os.ReadDir(elsewhere)
	require.NoError(t, err)
	assert.Empty(t, entries, "the second process writes nothing")

	require.NoError(t, os.WriteFile(finish, nil, 0o600))
	results := <-done
	require.Len(t, results, 1)
	require.NoError(t, results[0].Error)
	assert.Empty(t, second.CheckAndRenew(ctx), "the deployment is recorded")
	assert.Equal(t, int64(1), authority.issued.Load())
	for key := range stateRecords(t, localState(dir)) {
		assert.NotContains(t, key, "deployment-claims", "the claim is given up")
	}
}

// claimingManager returns a manager over the store in dir that claims the
// deployment of "web" for lease at a time.
func claimingManager(t *testing.T, dir string, lease time.Duration) *certificateManager {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Storage = localState(dir)
	cfg.Certificates["web"] = testCertSpec("acct")
	cm, ok := testCertificateManager(deployedInto(cfg, t.TempDir(), "")).(*certificateManager)
	require.True(t, ok)
	cm.lease = lease
	return cm
}

// TestCertificateManager_DeploymentClaim verifies who holds the claim of a
// deployment: one manager at a time, for as long as it renews the claim, and no
// longer than the lease after its process died.
func TestCertificateManager_DeploymentClaim(t *testing.T) {
	ctx := context.Background()
	var busy deploymentClaimedError

	t.Run("one of many", func(t *testing.T) {
		dir := t.TempDir()
		var holders, most atomic.Int64
		var wg sync.WaitGroup
		for range 6 {
			cm := claimingManager(t, dir, time.Minute)
			wg.Go(func() {
				_, release, err := cm.claimDeployment(ctx, "web")
				if err != nil {
					assert.ErrorAs(t, err, &deploymentClaimedError{})
					return
				}
				if now := holders.Add(1); now > most.Load() {
					most.Store(now)
				}
				time.Sleep(20 * time.Millisecond)
				holders.Add(-1)
				release()
			})
		}
		wg.Wait()
		assert.LessOrEqual(t, most.Load(), int64(1))
	})

	t.Run("a live holder outlasts its lease", func(t *testing.T) {
		// Long enough that a busy machine does not hold up a renewal until the
		// holder has to stop.
		const lease = 8 * time.Second
		dir := t.TempDir()
		first := claimingManager(t, dir, lease)
		work, release, err := first.claimDeployment(ctx, "web")
		require.NoError(t, err)
		_, nested, err := first.claimDeployment(work, "web")
		require.NoError(t, err, "work under the claim needs no second one")
		nested()

		time.Sleep(lease + time.Second)
		require.NoError(t, work.Err())
		_, _, err = claimingManager(t, dir, time.Minute).claimDeployment(ctx, "web")
		require.ErrorAs(t, err, &busy)

		release()
		_, release, err = claimingManager(t, dir, time.Minute).claimDeployment(ctx, "web")
		require.NoError(t, err)
		release()
	})

	t.Run("a dead holder", func(t *testing.T) {
		dir := t.TempDir()
		cm := claimingManager(t, dir, time.Minute)
		// The process that wrote this claim renews it no more.
		dead := &deploymentClaim{Holder: "dead", Name: "web"}
		leave := func(expires time.Time) {
			dead.Expires = expires
			require.NoError(t, withDeploymentClaims(cm.config, func(claims qrdbsdk.GenericDAO[*deploymentClaim]) error {
				return claims.Save(ctx, dead)
			}))
		}
		leave(time.Now().Add(time.Minute))
		_, _, err := cm.claimDeployment(ctx, "web")
		require.ErrorAs(t, err, &busy, "its lease still runs")

		leave(time.Now().Add(-time.Second))
		_, release, err := cm.claimDeployment(ctx, "web")
		require.NoError(t, err)
		release()
		assert.Empty(t, stateRecords(t, localState(dir)), "both claims are gone")
	})

	t.Run("a holder that cannot renew stops", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		work, release, err := claimingManager(t, dir, time.Second).claimDeployment(ctx, "web")
		require.NoError(t, err)
		defer release()
		// A regular file in the directory's place refuses every write.
		require.Eventually(t, func() bool {
			return os.RemoveAll(dir) == nil && os.WriteFile(dir, []byte("x"), 0o600) == nil
		}, 10*time.Second, time.Millisecond)
		select {
		case <-work.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the work goes on without its claim")
		}
	})
}
