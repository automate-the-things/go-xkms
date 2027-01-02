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

package embeddednode

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/preseal"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// ResolveNodeSeal keeps the function type its callers assign it to.
var _ func(*config.Config, *slog.Logger) (ResolvedNodeSeal, error) = ResolveNodeSeal

// cloudSealStores maps every cloud strategy to the key store its seal key
// lives in.
var cloudSealStores = map[seal.StrategyID]types.StoreType{
	seal.StrategyAWSKMS:  types.StoreAWSKMS,
	seal.StrategyGCPKMS:  types.StoreGCPKMS,
	seal.StrategyAzureKV: types.StoreAzureKV,
	seal.StrategyVault:   types.StoreVault,
}

// kmsSealer stands in for a cloud KMS: it seals under one AES-256-GCM key
// that never leaves it, so only the same instance can unseal what it sealed.
// The AEAD generates its own nonce and carries it in the ciphertext
// (NewGCMWithRandomNonce), the only GCM a fips140=only process may build.
type kmsSealer struct {
	aead cipher.AEAD
}

func newKMSSealer(t *testing.T) *kmsSealer {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCMWithRandomNonce(block)
	require.NoError(t, err)
	return &kmsSealer{aead: aead}
}

func (k *kmsSealer) Seal(_ context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	return &types.SealedData{
		Ciphertext: k.aead.Seal(nil, nil, data, nil),
		KeyID:      opts.KeyAttributes.CN,
	}, nil
}

func (k *kmsSealer) Unseal(_ context.Context, sealed *types.SealedData, _ *types.UnsealOptions) ([]byte, error) {
	return k.aead.Open(nil, nil, sealed.Ciphertext, nil)
}

func (k *kmsSealer) CanSeal() bool { return true }

// cloudNodeSeal returns the node seal a cloud strategy resolves to, sealing
// through sealer.
func cloudNodeSealThrough(id seal.StrategyID, sealer types.Sealer) ResolvedNodeSeal {
	strategy := seal.NewCloudKMSStrategy(id, sealer, seal.SealKeyAttributes(cloudSealStores[id]), nil)
	return ResolvedNodeSeal{Enabled: true, Strategy: strategy}
}

func cloudNodeSealConfig(t *testing.T, id seal.StrategyID) *config.Config {
	t.Helper()
	return &config.Config{
		Datastore: config.DatastoreConfig{Path: t.TempDir()},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: string(id)},
	}
}

// TestOpenEmbeddedNode_CloudSealAutoUnsealsAcrossBoots proves every cloud
// strategy, injected through NodeSealOptions, seals the node's own barrier
// on first boot and unseals it unattended on the next.
func TestOpenEmbeddedNode_CloudSealAutoUnsealsAcrossBoots(t *testing.T) {
	for id := range cloudSealStores {
		t.Run(string(id), func(t *testing.T) {
			cfg := cloudNodeSealConfig(t, id)
			sealer := newKMSSealer(t)
			for boot := 1; boot <= 2; boot++ {
				node, err := openEmbeddedNodeWithSeal(context.Background(),
					EmbeddedNodeOptions{Config: cfg, Logger: testLogger()}, cloudNodeSealThrough(id, sealer))
				require.NoError(t, err, "boot %d", boot)
				require.False(t, node.IsSealed(), "boot %d: a %s node seal must unseal unattended", boot, id)
				require.NotNil(t, node.BarrierRegistry(), "boot %d", boot)
				require.NoError(t, node.Close())
			}
		})
	}
}

// TestOpenEmbeddedNode_CloudSealUnderAnotherKeyStaysSealed proves a node
// whose root key was sealed under one KMS key does not open under another:
// the barrier stays sealed rather than serving data.
func TestOpenEmbeddedNode_CloudSealUnderAnotherKeyStaysSealed(t *testing.T) {
	cfg := cloudNodeSealConfig(t, seal.StrategyAWSKMS)
	opts := EmbeddedNodeOptions{Config: cfg, Logger: testLogger()}

	node, err := openEmbeddedNodeWithSeal(context.Background(), opts,
		cloudNodeSealThrough(seal.StrategyAWSKMS, newKMSSealer(t)))
	require.NoError(t, err)
	require.False(t, node.IsSealed())
	require.NoError(t, node.Close())

	node, err = openEmbeddedNodeWithSeal(context.Background(), opts,
		cloudNodeSealThrough(seal.StrategyAWSKMS, newKMSSealer(t)))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })
	require.True(t, node.IsSealed(), "a root key sealed under another KMS key must not unseal")

	err = node.Unseal(context.Background(), seal.Credentials{})
	require.ErrorIs(t, err, qrdbsdk.ErrInvalidCredentials)
	var unsealErr *seal.RootKeyUnsealError
	require.ErrorAs(t, err, &unsealErr)
	require.True(t, node.IsSealed())
}

// TestTenantBarrier_CloudSealRoundTrip proves a cloud strategy seals and
// unseals a per-tenant barrier built with go-qrdb's NewTenantBarrier.
func TestTenantBarrier_CloudSealRoundTrip(t *testing.T) {
	ctx := context.Background()
	strategy := cloudNodeSealThrough(seal.StrategyGCPKMS, newKMSSealer(t)).Strategy
	tb := newCloudTenantBarrier(t, qrdbsdk.NewMemoryBackend(), strategy)

	require.NoError(t, tb.Initialize(ctx, seal.Credentials{}))
	require.NoError(t, tb.Put(ctx, "secret", []byte("value")))
	require.NoError(t, tb.Seal())
	require.True(t, tb.IsSealed())
	_, err := tb.Get(ctx, "secret")
	require.ErrorIs(t, err, qrdbsdk.ErrSealed)

	require.NoError(t, tb.Unseal(ctx, seal.Credentials{}))
	got, err := tb.Get(ctx, "secret")
	require.NoError(t, err)
	require.Equal(t, []byte("value"), got)
}

// TestTenantBarrier_CloudSealUnderAnotherKeyIsATypedError proves a tenant
// barrier sealed under one KMS key refuses another with go-qrdb's typed
// unseal error, and stays sealed.
func TestTenantBarrier_CloudSealUnderAnotherKeyIsATypedError(t *testing.T) {
	ctx := context.Background()
	base := qrdbsdk.NewMemoryBackend()
	sealedUnder := cloudNodeSealThrough(seal.StrategyVault, newKMSSealer(t)).Strategy
	tb := newCloudTenantBarrier(t, base, sealedUnder)
	require.NoError(t, tb.Initialize(ctx, seal.Credentials{}))
	require.NoError(t, tb.Seal())

	other := cloudNodeSealThrough(seal.StrategyVault, newKMSSealer(t)).Strategy
	reopened := newCloudTenantBarrier(t, base, other)
	err := reopened.Unseal(ctx, seal.Credentials{})
	require.ErrorIs(t, err, qrdbsdk.ErrInvalidCredentials)
	var unsealErr *seal.RootKeyUnsealError
	require.ErrorAs(t, err, &unsealErr)
	require.Equal(t, seal.StrategyVault, unsealErr.Strategy)
	require.True(t, reopened.IsSealed())
}

func newCloudTenantBarrier(t *testing.T, base qrdbsdk.StorageBackend, strategy seal.SealingStrategy) *qrdbsdk.TenantBarrier {
	t.Helper()
	tb, err := qrdbsdk.NewTenantBarrier("tenant-a", testLogger(), base, qrdbsdk.BarrierConfig{
		PreferenceOrder: []seal.StrategyID{strategy.ID()},
		RootKeyPath:     "core/root-key",
	}, strategy)
	require.NoError(t, err)
	return tb
}

// TestNodeSealOptions_InjectsTheStrategy proves a resolved strategy reaches
// the node and its tenant barriers alongside tenant isolation, that a seal
// go-qrdb builds itself gets tenant isolation alone, and that a disabled seal
// injects nothing.
func TestNodeSealOptions_InjectsTheStrategy(t *testing.T) {
	nodeOpts, serverOpts, err := NodeSealOptions(cloudNodeSealThrough(seal.StrategyAzureKV, newKMSSealer(t)))
	require.NoError(t, err)
	require.Len(t, nodeOpts, 3)
	require.Len(t, serverOpts, 1)

	nodeOpts, serverOpts, err = NodeSealOptions(ResolvedNodeSeal{Enabled: true})
	require.NoError(t, err)
	require.Len(t, nodeOpts, 2)
	require.Empty(t, serverOpts)

	nodeOpts, serverOpts, err = NodeSealOptions(ResolvedNodeSeal{})
	require.NoError(t, err)
	require.Empty(t, nodeOpts)
	require.Empty(t, serverOpts)
}

// TestOpenEmbeddedNode_TenantsGetEveryIsolationMode proves the node opened
// for an enabled seal admits its tenants under the operator default
// entitlements, not go-qrdb's prefix-only default: a barrier-isolated,
// system-managed tenant clears the entitlement gate.
func TestOpenEmbeddedNode_TenantsGetEveryIsolationMode(t *testing.T) {
	cfg := cloudNodeSealConfig(t, seal.StrategyGCPKMS)
	node, err := openEmbeddedNodeWithSeal(context.Background(), EmbeddedNodeOptions{Config: cfg, Logger: testLogger()},
		cloudNodeSealThrough(seal.StrategyGCPKMS, newKMSSealer(t)))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })

	_, err = node.Services().Tenant.CreateTenant(context.Background(), "tenant-a", "Tenant A",
		qrdbsdk.TenantIsolationBarrier, qrdbsdk.WithBarrierAutoUnseal(true))
	var entErr *qrdbsdk.EntitlementError
	require.False(t, errors.As(err, &entErr), "the operator default entitlements refused the tenant: %v", err)
}

// TestTenantDefaultEntitlements_PermitsEveryIsolationMode pins the operator
// default: every isolation tier and the system-managed auto-unseal mode.
func TestTenantDefaultEntitlements_PermitsEveryIsolationMode(t *testing.T) {
	ent := tenantDefaultEntitlements()
	require.ElementsMatch(t, []string{
		string(qrdbsdk.TenantIsolationPrefix),
		string(qrdbsdk.TenantIsolationBarrier),
		string(qrdbsdk.TenantIsolationVolume),
		string(qrdbsdk.TenantIsolationRaft),
	}, ent.AllowedIsolationModes)
	require.True(t, ent.AllowSystemManagedBarrier)
	require.True(t, ent.AllowVolumeStorage)
	require.True(t, ent.AllowDedicatedRaft)
	require.True(t, ent.AllowDedicatedWAL)
	require.NotSame(t, ent, tenantDefaultEntitlements(), "each caller gets its own copy")
}

// TestNodeSealOptions_UnregistrableStrategyFailsClosed proves a strategy the
// registry refuses -- here one claiming go-qrdb's built-in "passphrase" ID --
// is an error, never a node opened without its seal.
func TestNodeSealOptions_UnregistrableStrategyFailsClosed(t *testing.T) {
	strategy := seal.NewCloudKMSStrategy("passphrase", newKMSSealer(t), seal.SealKeyAttributes(types.StoreAWSKMS), nil)
	_, _, err := NodeSealOptions(ResolvedNodeSeal{Enabled: true, Strategy: strategy})
	var nodeErr *NodeSealError
	require.ErrorAs(t, err, &nodeErr)
}

// TestResolveNodeSeal_UnknownStrategyFailsClosed proves a strategy no
// resolver knows is refused instead of leaving the data plane unsealed.
func TestResolveNodeSeal_UnknownStrategyFailsClosed(t *testing.T) {
	cfg := cloudNodeSealConfig(t, "rot13")
	res, err := ResolveNodeSeal(cfg, testLogger())
	var nodeErr *NodeSealError
	require.ErrorAs(t, err, &nodeErr)
	require.Contains(t, nodeErr.Reason, "unknown barrier strategy")
	require.False(t, res.Enabled)
}

// TestResolveCloudNodeSeal_NotCompiledInFailsClosed proves a cloud strategy
// whose provider is absent from the binary names the missing build tag.
func TestResolveCloudNodeSeal_NotCompiledInFailsClosed(t *testing.T) {
	registered, ok := cloudNodeSeals[seal.StrategyAWSKMS]
	delete(cloudNodeSeals, seal.StrategyAWSKMS)
	t.Cleanup(func() {
		if ok {
			cloudNodeSeals[seal.StrategyAWSKMS] = registered
		}
	})

	_, err := resolveCloudNodeSeal(context.Background(), cloudNodeSealConfig(t, seal.StrategyAWSKMS), "awskms", testLogger(), nil)
	var nodeErr *NodeSealError
	require.ErrorAs(t, err, &nodeErr)
	require.Contains(t, nodeErr.Reason, "build tag awskms")
}

// TestResolveCloudNodeSeal_RequiresDatastorePath proves the seal key
// metadata is never written relative to the working directory.
func TestResolveCloudNodeSeal_RequiresDatastorePath(t *testing.T) {
	withCloudNodeSeal(t, seal.StrategyAWSKMS, func(context.Context, *config.Config, storage.Backend, *slog.Logger, presealRead) (types.KeyProvider, error) {
		t.Fatal("the backend must not be built without a datastore path")
		return nil, nil
	})
	cfg := cloudNodeSealConfig(t, seal.StrategyAWSKMS)
	cfg.Datastore.Path = ""

	_, err := resolveCloudNodeSeal(context.Background(), cfg, "awskms", testLogger(), nil)
	var pathErr *ErrDatastorePathRequired
	require.ErrorAs(t, err, &pathErr)
}

// TestResolveCloudNodeSeal_UnusableMetadataDirFailsClosed proves seal key
// metadata that cannot be stored refuses the seal before any backend is built.
func TestResolveCloudNodeSeal_UnusableMetadataDirFailsClosed(t *testing.T) {
	withCloudNodeSeal(t, seal.StrategyAWSKMS, func(context.Context, *config.Config, storage.Backend, *slog.Logger, presealRead) (types.KeyProvider, error) {
		t.Fatal("the backend must not be built without its metadata store")
		return nil, nil
	})
	cfg := cloudNodeSealConfig(t, seal.StrategyAWSKMS)
	cfg.Datastore.Path = filepath.Join(cfg.Datastore.Path, "file")
	require.NoError(t, os.WriteFile(cfg.Datastore.Path, nil, 0o600))

	res, err := resolveCloudNodeSeal(context.Background(), cfg, "awskms", testLogger(), nil)
	var nodeErr *NodeSealError
	require.ErrorAs(t, err, &nodeErr)
	require.Contains(t, nodeErr.Reason, "seal key metadata")
	require.False(t, res.Enabled)
}

// TestResolveCloudNodeSeal_BackendErrorFailsClosed proves a backend that
// cannot be built is a NodeSealError carrying the cause.
func TestResolveCloudNodeSeal_BackendErrorFailsClosed(t *testing.T) {
	cause := errors.New("no ambient credentials")
	withCloudNodeSeal(t, seal.StrategyAWSKMS, func(context.Context, *config.Config, storage.Backend, *slog.Logger, presealRead) (types.KeyProvider, error) {
		return nil, cause
	})

	res, err := resolveCloudNodeSeal(context.Background(), cloudNodeSealConfig(t, seal.StrategyAWSKMS), "awskms", testLogger(), nil)
	var nodeErr *NodeSealError
	require.ErrorAs(t, err, &nodeErr)
	require.ErrorIs(t, err, cause)
	require.False(t, res.Enabled)
}

// credentialReader is a cloudidentity.CredentialReader over a map.
type credentialReader map[string]string

func (r credentialReader) RetrieveCredentialBuffer(_ context.Context, name string) (*secure.Buffer, error) {
	return secure.NewBufferFromBytes([]byte(r[name]))
}

// TestResolveNodeSealWithReader_ReadsThroughTheReader proves a cloud seal
// reads its credential through the caller's reader and opens no TPM of its
// own, and that a missing reader is refused.
func TestResolveNodeSealWithReader_ReadsThroughTheReader(t *testing.T) {
	const name = "platform/awskms-credential"
	withPresealed(t, map[string]string{name: "own open"})
	stop := errors.New("credential read")
	var got string
	withCloudNodeSeal(t, seal.StrategyAWSKMS, func(ctx context.Context, _ *config.Config, _ storage.Backend, _ *slog.Logger, read presealRead) (types.KeyProvider, error) {
		secret, err := read(ctx, name)
		if err != nil {
			return nil, err
		}
		defer secret.Destroy()
		if err := secret.WithBytes(func(document []byte) error {
			got = string(document)
			return nil
		}); err != nil {
			return nil, err
		}
		return nil, stop
	})
	cfg := cloudNodeSealConfig(t, seal.StrategyAWSKMS)
	cfg.Datastore.Mode = "standalone"

	_, err := ResolveNodeSealWithReader(cfg, testLogger(), credentialReader{name: "caller's reader"})
	require.ErrorIs(t, err, stop)
	require.Equal(t, "caller's reader", got)

	_, err = ResolveNodeSeal(cfg, testLogger())
	require.ErrorIs(t, err, stop)
	require.Equal(t, "own open", got)

	got = ""
	var nodeErr *NodeSealError
	_, err = ResolveNodeSealWithReader(cfg, testLogger(), nil)
	require.ErrorAs(t, err, &nodeErr)
	require.Empty(t, got)

	nodeErr = nil
	_, err = ResolveNodeSealWithReader(cfg, testLogger(), (*credentialReader)(nil))
	require.ErrorAs(t, err, &nodeErr)
	require.Empty(t, got)
}

// withCloudNodeSeal registers backend as id's node seal for one test.
func withCloudNodeSeal(t *testing.T, id seal.StrategyID, backend cloudNodeSealBackend) {
	t.Helper()
	registered, ok := cloudNodeSeals[id]
	registerCloudNodeSeal(id, cloudSealStores[id], backend)
	t.Cleanup(func() {
		if ok {
			cloudNodeSeals[id] = registered
			return
		}
		delete(cloudNodeSeals, id)
	})
}

// kmsProvider is an in-process cloud KMS key provider: it seals through
// kmsSealer, keeps the seal key's existence in memory and records Close. The
// embedded interface is nil, so a call the seal path must not make panics.
type kmsProvider struct {
	types.SymmetricKeyProvider
	*kmsSealer
	generated int
	closed    bool
}

func (p *kmsProvider) GetSymmetricKey(context.Context, *types.KeyAttributes) (types.SymmetricKey, error) {
	if p.generated == 0 {
		return nil, backend.ErrKeyNotFound
	}
	return nil, nil
}

func (p *kmsProvider) GenerateSymmetricKey(context.Context, *types.KeyAttributes) (types.SymmetricKey, error) {
	p.generated++
	return nil, nil
}

func (p *kmsProvider) Close() error {
	p.closed = true
	return nil
}

// closeRecorder is a key provider and metadata store that cannot seal and
// records whether it was closed.
type closeRecorder struct {
	types.KeyProvider
	storage.Backend
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

// TestResolveNodeSeal_CloudProvisionsTheSealKeyOnce proves a cloud strategy
// generates its seal key on first boot, reuses it on the next, and that the
// resolved seal's Close releases the provider.
func TestResolveNodeSeal_CloudProvisionsTheSealKeyOnce(t *testing.T) {
	provider := &kmsProvider{kmsSealer: newKMSSealer(t)}
	withCloudNodeSeal(t, seal.StrategyAWSKMS, func(context.Context, *config.Config, storage.Backend, *slog.Logger, presealRead) (types.KeyProvider, error) {
		return provider, nil
	})
	cfg := cloudNodeSealConfig(t, seal.StrategyAWSKMS)

	for boot := 1; boot <= 2; boot++ {
		provider.closed = false
		res, err := ResolveNodeSeal(cfg, testLogger())
		require.NoError(t, err, "boot %d", boot)
		require.True(t, res.Enabled, "boot %d", boot)
		require.Equal(t, seal.StrategyAWSKMS, res.Strategy.ID(), "boot %d", boot)
		require.Equal(t, 1, provider.generated, "boot %d: the seal key is generated once", boot)

		require.NoError(t, res.Close())
		require.True(t, provider.closed, "boot %d", boot)
	}
}

// TestCloudNodeSealFromProvider_NonSealerReleasesEverything proves a provider
// that cannot seal is a typed refusal that closes both the provider and the
// seal key metadata store.
func TestCloudNodeSealFromProvider_NonSealerReleasesEverything(t *testing.T) {
	provider, metadata := &closeRecorder{}, &closeRecorder{}

	res, err := cloudNodeSealFromProvider(context.Background(), seal.StrategyAWSKMS, types.StoreAWSKMS, provider, metadata)
	var nodeErr *NodeSealError
	require.ErrorAs(t, err, &nodeErr)
	var unavailable *seal.ErrSealBackendUnavailable
	require.ErrorAs(t, err, &unavailable)
	require.False(t, res.Enabled)
	require.True(t, provider.closed, "the provider must be closed")
	require.True(t, metadata.closed, "the seal key metadata must be closed")
}

// cloudSealCredentialCase is one provider's part of the tests of a cloud
// seal's credential source. The file built under the provider's own tag adds
// it.
type cloudSealCredentialCase struct {
	provider cloudidentity.Provider
	// scope is what the provider's key service is asked for.
	scope string
	// configure adds the provider's backends section, static credentials
	// included, with setting as its credential_source.
	configure func(cfg *config.Config, setting string)
	// source returns the credential source of the node seal's backend
	// configuration, once it has checked that no static credential is in it.
	source func(t *testing.T, cfg *config.Config) (cloudidentity.Source, error)
}

var cloudSealCredentialCases = map[seal.StrategyID]cloudSealCredentialCase{}

// staticSource is a credential source with one bearer token.
type staticSource struct {
	provider cloudidentity.Provider
	account  string
}

func (s *staticSource) Credential(context.Context, string) (*cloudidentity.Credential, error) {
	return &cloudidentity.Credential{
		Provider: s.provider, Account: s.account, KeyID: "instance-key",
		Secret: []byte("instance-secret"), Token: []byte("instance-token"),
	}, nil
}

// withInstanceSource puts a static source in place of the machine's identity.
func withInstanceSource(t *testing.T) {
	t.Helper()
	real := newCloudSealInstance
	newCloudSealInstance = func(provider cloudidentity.Provider, account string) (cloudidentity.Source, error) {
		return &staticSource{provider: provider, account: account}, nil
	}
	t.Cleanup(func() { newCloudSealInstance = real })
}

// withPresealed puts secrets in place of the pre-barrier store.
func withPresealed(t *testing.T, secrets map[string]string) {
	t.Helper()
	real := readCloudSealPreseal
	readCloudSealPreseal = func(_ context.Context, _ *config.Config, name string, _ *slog.Logger) ([]byte, error) {
		secret, ok := secrets[name]
		if !ok {
			return nil, &preseal.NotFoundError{Name: name}
		}
		return []byte(secret), nil
	}
	t.Cleanup(func() { readCloudSealPreseal = real })
}

// tokenEndpoints answers in place of the providers' token endpoints and
// records the hosts asked.
type tokenEndpoints struct{ hosts []string }

func (e *tokenEndpoints) RoundTrip(req *http.Request) (*http.Response, error) {
	e.hosts = append(e.hosts, req.URL.Host)
	w := httptest.NewRecorder()
	_, _ = io.WriteString(w, `{"access_token":"preseal-token","token_type":"Bearer","expires_in":3600}`)
	return w.Result(), nil
}

// presealedCredentials returns the stored document of every provider under
// the name its seal reads.
func presealedCredentials(t *testing.T) map[string]string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyFile, err := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "seal@project.iam.gserviceaccount.com", "private_key_id": "1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	require.NoError(t, err)
	return map[string]string{
		"platform/awskms-credential":  `{"access_key_id":"preseal-key","secret_access_key":"preseal-secret","session_token":"preseal-token"}`,
		"platform/gcpkms-credential":  string(keyFile),
		"platform/azurekv-credential": `{"tenant_id":"tenant","client_id":"client","client_secret":"preseal-secret"}`,
	}
}

// TestCloudNodeSeal_TakesCredentialFromSource proves the node seal's backend
// gets the credential of the source credential_source names, and none of the
// section's static ones.
func TestCloudNodeSeal_TakesCredentialFromSource(t *testing.T) {
	withInstanceSource(t)
	withPresealed(t, presealedCredentials(t))
	endpoints := &tokenEndpoints{}
	transport := http.DefaultTransport
	http.DefaultTransport = endpoints
	t.Cleanup(func() { http.DefaultTransport = transport })

	for id, tc := range cloudSealCredentialCases {
		for _, setting := range []string{"instance", "preseal"} {
			t.Run(string(id)+"/"+setting, func(t *testing.T) {
				endpoints.hosts = nil
				cfg := cloudNodeSealConfig(t, id)
				tc.configure(cfg, setting)
				source, err := tc.source(t, cfg)
				require.NoError(t, err)

				cred, err := source.Credential(context.Background(), tc.scope)
				require.NoError(t, err)
				require.Equal(t, tc.provider, cred.Provider)
				require.Equal(t, "backends."+string(id), cred.Account)
				require.Equal(t, setting+"-token", string(cred.Token))
				if tc.provider == cloudidentity.ProviderAWS {
					require.Equal(t, setting+"-key", cred.KeyID)
					require.Equal(t, setting+"-secret", string(cred.Secret))
				}
				traded := setting == "preseal" && tc.provider != cloudidentity.ProviderAWS
				require.Equal(t, traded, len(endpoints.hosts) == 1, "asked %v", endpoints.hosts)
			})
		}
	}
}

// TestCloudNodeSeal_NoSourceNamedRefusesStart proves a seal section that names
// neither source stops the start with an error that names the setting, before
// any source is made.
func TestCloudNodeSeal_NoSourceNamedRefusesStart(t *testing.T) {
	for id, tc := range cloudSealCredentialCases {
		for _, setting := range []string{"", "default", "Instance", "instance,preseal"} {
			t.Run(string(id)+"/"+setting, func(t *testing.T) {
				cfg := cloudNodeSealConfig(t, id)
				tc.configure(cfg, setting)

				node, _, err := OpenEmbeddedNode(context.Background(), EmbeddedNodeOptions{Config: cfg, Logger: testLogger()})
				require.Nil(t, node)
				var nodeErr *NodeSealError
				require.ErrorAs(t, err, &nodeErr)
				require.ErrorContains(t, err, "backends."+string(id)+".credential_source must be")
			})
		}
	}
}

// TestCloudNodeSeal_PresealedCredentialMissing proves a preseal source without
// its secret is an error that names the secret, with no other source tried.
func TestCloudNodeSeal_PresealedCredentialMissing(t *testing.T) {
	withPresealed(t, nil)
	for id, tc := range cloudSealCredentialCases {
		t.Run(string(id), func(t *testing.T) {
			cfg := cloudNodeSealConfig(t, id)
			tc.configure(cfg, "preseal")
			source, err := tc.source(t, cfg)
			require.NoError(t, err)

			cred, err := source.Credential(context.Background(), tc.scope)
			require.Nil(t, cred)
			var notFound *preseal.NotFoundError
			require.ErrorAs(t, err, &notFound)
			var nodeErr *NodeSealError
			require.ErrorAs(t, err, &nodeErr)
			require.Contains(t, nodeErr.Reason, "platform/"+string(id)+"-credential")
		})
	}
}

// TestCloudNodeSealFailure_NamesTheRefusedAccount proves the one line a
// failed seal prints names the account the provider refused.
func TestCloudNodeSealFailure_NamesTheRefusedAccount(t *testing.T) {
	refused := &cloudidentity.AuthError{
		Provider: cloudidentity.ProviderAWS, Account: "backends.awskms", Err: errors.New("status 403"),
	}
	err := cloudNodeSealFailure("provisioning the awskms seal key", refused, nil)
	require.ErrorIs(t, err, cloudidentity.ErrAuthentication)
	require.Contains(t, err.Error(), "provisioning the awskms seal key: ")
	require.Contains(t, err.Error(), "backends.awskms")
}
