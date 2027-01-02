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

//go:build tpm_simulator && awskms

package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/preseal"
	xkmsseal "github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	qrdbstorage "github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// awsSealAccount is an AWS account on the loopback interface that creates one
// key and encrypts under it. It keeps the signature of every encrypt request.
func awsSealAccount(t *testing.T) (endpoint string, encrypts <-chan string) {
	t.Helper()
	signed := make(chan string, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch _, operation, _ := strings.Cut(r.Header.Get("X-Amz-Target"), "."); operation {
		case "CreateKey":
			_, _ = io.WriteString(w, `{"KeyMetadata":{"KeyId":"seal-key"}}`)
		case "CreateAlias":
		case "Encrypt":
			signed <- r.Header.Get("Authorization")
			_, _ = io.WriteString(w, `{"KeyId":"seal-key","CiphertextBlob":"c2VhbGVk"}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"__type":"NotFoundException"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, signed
}

const awsSealSecret = "platform/awskms-credential"

// sealAWSCredential seals an AWS credential in the pre-barrier store of cfg.
func sealAWSCredential(t *testing.T, s *Server, cfg *config.Config) {
	t.Helper()
	secrets, closeSecrets, err := embeddednode.OpenPreseal(cfg, s.logger)
	require.NoError(t, err)
	require.NoError(t, secrets.Put(t.Context(), awsSealSecret,
		[]byte(`{"access_key_id":"sealed-key","secret_access_key":"sealed-secret"}`)))
	require.NoError(t, closeSecrets())
}

// newHeldTPMServer returns a server whose tpm2 key backend holds the TPM, with
// an AWS node seal that reads its credential from the pre-barrier store. The
// datastore, which holds the backend's key records, is the caller's to close.
func newHeldTPMServer(t *testing.T) (s *Server, ds *datastore.Datastore, encrypts <-chan string) {
	t.Helper()
	endpoint, encrypts := awsSealAccount(t)
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Mode: "standalone", Path: t.TempDir()},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: string(xkmsseal.StrategyAWSKMS)},
		Backends: config.BackendsConfig{
			TPM2:   &config.TPM2Config{Enabled: true, UseSimulator: true},
			AWSKMS: &config.AWSKMSConfig{Region: "us-east-1", Endpoint: endpoint, CredentialSource: "preseal"},
		},
	}
	s = newMinimalServer(t, cfg)
	sealAWSCredential(t, s, cfg)
	require.NoError(t, s.resolveNodeSeal())
	t.Cleanup(s.releaseNodeSeal)

	ds, err := datastore.Open(t.Context(),
		&config.Config{Datastore: config.DatastoreConfig{Engine: "memory", Path: t.TempDir()}}, s.logger)
	require.NoError(t, err)
	s.datastore.Store(ds)
	s.setSharedStorage(qrdbstorage.NewBackend(ds.Client().KV()))

	s.keyProviders = map[string]types.KeyProvider{}
	s.backends = map[string]xkms.Backend{}
	s.shutdownCh = make(chan struct{})
	require.NoError(t, s.initTPM2Backend())
	require.NoError(t, s.initializeKeyStore())
	require.True(t, s.heldTPM.holds(s.keyProviders["tpm2"]))
	t.Cleanup(s.closeBackends)
	return s, ds, encrypts
}

// within fails the test when step is not done in a minute: a second open of
// the TPM hangs.
func within(t *testing.T, step string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatalf("%s: not done in time", step)
	}
}

// holdFirstRead holds the first read of the pre-barrier store at the place
// where it has the connection and has not used the TPM yet.
func holdFirstRead(t *testing.T) (reached <-chan struct{}, resume func()) {
	t.Helper()
	at, gate := make(chan struct{}), make(chan struct{})
	var first, once sync.Once
	resume = func() { once.Do(func() { close(gate) }) }
	open := openPresealKeys
	openPresealKeys = func(dir string, logger *slog.Logger) (store.KeyBackend, func() error, error) {
		first.Do(func() {
			close(at)
			<-gate
		})
		return open(dir, logger)
	}
	t.Cleanup(func() {
		resume()
		openPresealKeys = open
	})
	return at, resume
}

// TestPresealReader_ReadsWithoutTheBarrierProtectedStore proves a cloud node
// seal and the cloud platform sealer read their credential over the TPM the
// tpm2 key backend holds while that backend's key store, which is behind the
// barrier, is unavailable.
func TestPresealReader_ReadsWithoutTheBarrierProtectedStore(t *testing.T) {
	s, ds, encrypts := newHeldTPMServer(t)
	require.NoError(t, ds.Close())
	records := s.keyProviders["tpm2"].(*tpm2backend.Backend).KeyBackend()
	_, err := records.Get(&types.KeyAttributes{CN: "any"}, store.FSEXT_PLATFORM_POLICY)
	require.Error(t, err)
	require.NotErrorIs(t, err, store.ErrBlobNotFound, "the store must be unavailable, not empty")

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := s.nodeSealStrategy.SealRootKey(context.Background(), make([]byte, 32), xkmsseal.Credentials{})
		assert.NoError(t, err)
		secret, err := readPlatformPreseal(s.presealReader(), context.Background(), awsSealSecret)
		assert.NoError(t, err)
		assert.Contains(t, string(secret), "sealed-key")
	}()
	within(t, "reading the credential", done)
	require.NotEmpty(t, encrypts)
	assert.Contains(t, <-encrypts, "Credential=sealed-key/")
}

// presealWriter is a presealTPM that seals with the same key store it unseals
// with, as embeddednode.OpenPreseal does over a connection of its own.
type presealWriter struct{ *presealTPM }

func (w *presealWriter) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	own := *opts
	own.Backend = w.keys
	return w.TPM.Seal(ctx, data, &own)
}

// TestPresealReader_ReadsAfterAVerifiedPIN proves a PIN verified on the held
// TPM, whose policy record is in the datastore, does not tie a read of the
// pre-barrier store to that datastore.
func TestPresealReader_ReadsAfterAVerifiedPIN(t *testing.T) {
	const pin = "operator-pin-4821"
	s, ds, _ := newHeldTPMServer(t)
	held := s.keyProviders["tpm2"].(*tpm2backend.Backend)
	pks, err := pkgtpm2.AttachPlatformKeyStore(s.logger, held.TPM(), held.KeyBackend())
	require.NoError(t, err)
	require.NoError(t, pks.Initialize("", pin))
	require.NoError(t, pks.VerifyAuth(pin))

	// The enrollment replaced the SRK, so the credential is sealed again.
	keyDir, err := embeddednode.ResolveTPM2KeyDir(s.config)
	require.NoError(t, err)
	keys, closeKeys, err := openPresealKeys(keyDir, s.logger)
	require.NoError(t, err)
	dir, err := embeddednode.ResolvePresealDir(s.config)
	require.NoError(t, err)
	secrets, err := preseal.Open(&presealWriter{&presealTPM{TPM: held.TPM(), keys: keys}}, dir, s.logger)
	require.NoError(t, err)
	require.NoError(t, secrets.Put(t.Context(), awsSealSecret, []byte("sealed after the enrollment")))
	require.NoError(t, secrets.Close())
	require.NoError(t, closeKeys())

	srk, err := held.TPM().PlatformSRKAttributes()
	require.NoError(t, err)
	require.NotNil(t, srk.Password)
	require.Equal(t, pin, string(srk.Password.Bytes()), "the connection must hold the verified PIN")
	require.NoError(t, ds.Close())

	secret, err := s.presealReader().read(t.Context(), awsSealSecret)
	require.NoError(t, err)
	assert.Equal(t, "sealed after the enrollment", string(secret))
	srk, err = held.TPM().PlatformSRKAttributes()
	require.NoError(t, err)
	assert.Equal(t, pin, string(srk.Password.Bytes()), "the read must leave the verified PIN in place")
}

// TestPresealReader_KeepsTheBootConfiguration proves a running seal stays on
// the directory and the TPM it started on, both when a reload names another
// datastore.path and when the configuration the server was given changes. The
// read and the changes start together, for the race detector.
func TestPresealReader_KeepsTheBootConfiguration(t *testing.T) {
	s, _, encrypts := newHeldTPMServer(t)
	sealRootKey := func() error {
		_, err := s.nodeSealStrategy.SealRootKey(context.Background(), make([]byte, 32), xkmsseal.Credentials{})
		return err
	}
	given := s.config
	reloaded := *given
	reloaded.Datastore.Path = t.TempDir()
	reloaded.Auth = config.AuthConfig{Enabled: true, Type: "mtls"}
	reloaded.TLS.Enabled = true
	reloaded.Logging = config.LoggingConfig{Level: "error", Format: "text"}

	start, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		<-start
		assert.NoError(t, sealRootKey())
	}()
	close(start)
	require.NoError(t, s.Reload(&reloaded))
	given.Datastore.Path = t.TempDir()
	given.Backends.TPM2.UseSimulator = false
	given.Backends.TPM2.DevicePath = filepath.Join(t.TempDir(), "absent")
	given.Backends.TPM2.SRKHandle = 0x81000099
	within(t, "sealing during the reload", done)

	require.Equal(t, reloaded.Datastore.Path, s.config.Datastore.Path)
	require.NoError(t, sealRootKey())
	require.Len(t, encrypts, 2)
	for range 2 {
		assert.Contains(t, <-encrypts, "Credential=sealed-key/")
	}
}

// drainingStorage is a shared storage backend whose Close stands for the close
// of the node: it returns once the node's own work is done.
type drainingStorage struct {
	storage.Backend
	drain func()
}

func (d *drainingStorage) Close() error {
	d.drain()
	return d.Backend.Close()
}

// TestHeldTPM_StaysOpenUntilTheNodeDrained proves the TPM outlives the node on
// a shutdown and on a failed start: a read held before the teardown finishes on
// the open TPM, so does one the node makes while it drains, and a read after
// the close is refused without a second open.
func TestHeldTPM_StaysOpenUntilTheNodeDrained(t *testing.T) {
	for name, teardown := range map[string]func(*Server) error{
		"shutdown":     (*Server).Shutdown,
		"failed start": func(s *Server) error { s.closeBackends(); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := newHeldTPMServer(t)
			reader := s.presealReader()
			read := func(step string) {
				secret, err := reader.read(context.Background(), awsSealSecret)
				assert.NoError(t, err, step)
				assert.Contains(t, string(secret), "sealed-key", step)
			}
			reached, resume := holdFirstRead(t)
			readDone, draining, closed := make(chan struct{}), make(chan struct{}), make(chan struct{})
			s.setSharedStorage(&drainingStorage{Backend: s.sharedStorage(), drain: func() {
				close(draining)
				<-readDone
				read("while the node drains")
			}})

			go func() {
				defer close(readDone)
				read("held before the teardown")
			}()
			within(t, "the held read", reached)
			go func() {
				defer close(closed)
				assert.NoError(t, teardown(s))
			}()
			within(t, "the teardown reaching the node", draining)
			resume()
			within(t, "the teardown", closed)

			_, err := reader.read(context.Background(), awsSealSecret)
			require.ErrorIs(t, err, errHeldTPMClosed)
			_, err = s.nodeSealStrategy.SealRootKey(context.Background(), make([]byte, 32), xkmsseal.Credentials{})
			require.Error(t, err, "the teardown releases the node seal")
		})
	}
}

// TestNew_FailedStartKeepsTheTPMForTheNode proves a start that fails once the
// node runs and the platform store has the TPM open closes the TPM after the
// node: a read during the teardown of the node is served, a later one refused.
func TestNew_FailedStartKeepsTheTPMForTheNode(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	endpoint, _ := awsSealAccount(t)
	cfg := qrdbBarrierConfig(t)
	cfg.Datastore.Mode = "standalone"
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: string(xkmsseal.StrategyAWSKMS)}
	cfg.Credentials.SealStrategy = "tpm2"
	cfg.Backends.TPM2 = &config.TPM2Config{Enabled: true, UseSimulator: true}
	cfg.Backends.AWSKMS = &config.AWSKMSConfig{Region: "us-east-1", Endpoint: endpoint, CredentialSource: "preseal"}
	// An inline secret is refused after the platform store is up.
	cfg.Backends.PKCS11 = &config.PKCS11Config{Pin: &types.SecretValue{Raw: "1234"}}
	sealAWSCredential(t, newMinimalServer(t, cfg), cfg)

	var reader *presealReader
	torndown := 0
	srv, err := newServerWithCleanup(t, cfg, func(s *Server) {
		s.nodeOptionsObserver = func([]qrdbserver.ServerOption, []qrdbnode.NodeOption) {
			reader = s.presealReader()
			sealClose := s.nodeSealClose
			s.nodeSealClose = func() error {
				torndown++
				assert.NotNil(t, s.heldTPM.backend.Load(), "the failed step must leave the TPM open for the node")
				secret, err := reader.read(context.Background(), awsSealSecret)
				assert.NoError(t, err, "a read while the node is torn down")
				assert.Contains(t, string(secret), "sealed-key")
				if sealClose == nil {
					return nil
				}
				return sealClose()
			}
		}
	})
	require.Nil(t, srv)
	var svcErr *ErrServiceInit
	require.ErrorAs(t, err, &svcErr)
	require.Equal(t, "config secret resolution", svcErr.Service)
	require.Equal(t, 1, torndown)

	_, err = reader.read(context.Background(), awsSealSecret)
	require.ErrorIs(t, err, errHeldTPMClosed)
}

// probedProvider is a PKCS#11 provider that runs probe as it closes.
type probedProvider struct {
	types.KeyProvider
	probe func()
}

func (p *probedProvider) Close() error {
	p.probe()
	return nil
}

// providerKeystore is a keystore that closes the key provider under it.
type providerKeystore struct {
	xkms.Backend
	provider types.KeyProvider
}

func (k *providerKeystore) Close() error { return k.provider.Close() }

func (k *providerKeystore) KeyProvider() types.KeyProvider { return k.provider }

// TestHeldTPM_ClosesAfterTheNodeAndThePKCS11Provider proves the order of a
// shutdown and of a failed start: the node, the PKCS#11 provider, the held TPM,
// each closed once.
func TestHeldTPM_ClosesAfterTheNodeAndThePKCS11Provider(t *testing.T) {
	for name, teardown := range map[string]func(*Server) error{
		"shutdown":     (*Server).Shutdown,
		"failed start": func(s *Server) error { s.closeBackends(); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := newHeldTPMServer(t)
			reader := s.presealReader()
			order := &closeOrder{}
			closes := func(event string) func() {
				return func() {
					order.add(event)
					_, err := reader.read(context.Background(), awsSealSecret)
					assert.NoError(t, err, "the TPM must be open as the %s closes", event)
				}
			}
			s.setSharedStorage(&drainingStorage{Backend: s.sharedStorage(), drain: closes(closedNode)})
			provider := &probedProvider{probe: closes(closedProvider)}
			s.keyProviders[string(xkms.BackendPKCS11)] = provider
			s.backends[string(xkms.BackendPKCS11)] = &providerKeystore{provider: provider}

			done := make(chan struct{})
			go func() {
				defer close(done)
				assert.NoError(t, teardown(s))
			}()
			within(t, "the teardown", done)

			assert.Equal(t, []string{closedNode, closedProvider}, order.list())
			_, err := reader.read(context.Background(), awsSealSecret)
			require.ErrorIs(t, err, errHeldTPMClosed)
		})
	}
}
