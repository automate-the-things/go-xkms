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

package nodebackup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/barriertest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const (
	softwareName = "software"
	hardwareName = "hardware"
	tenantA      = "tenant-a"
	tenantB      = "tenant-b"
)

// errListing is the failure a test makes a listing answer with.
var errListing = errors.New("listing refused")

// hardwareProvider is the software backend declaring its keys hardware-held.
// listErr, when set, fails its key listing; foreign are listed after its own
// keys.
type hardwareProvider struct {
	types.SymmetricKeyProvider
	listErr error
	foreign []*types.KeyAttributes
}

func (p *hardwareProvider) Capabilities() types.Capabilities {
	caps := p.SymmetricKeyProvider.Capabilities()
	caps.HardwareBacked = true
	return caps
}

func (p *hardwareProvider) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if p.listErr != nil {
		return nil, p.listErr
	}
	keys, err := p.SymmetricKeyProvider.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	return append(keys, p.foreign...), nil
}

// foreignSecretKey describes a secret key other software put on a token, as
// the PKCS#11 backend lists it.
func foreignSecretKey(label string) *types.KeyAttributes {
	return &types.KeyAttributes{CN: label, KeyType: types.KeyTypeSecret, StoreType: types.StorePKCS11}
}

// testNode is a real XKMSService behind the embedded client, with a software
// backend, a hardware-declaring one and two tenants.
type testNode struct {
	client   *embedded.Transport
	service  *xkms.XKMSService
	backends map[string]xkms.Backend
	hardware *hardwareProvider
}

func newTestNode(t *testing.T) *testNode {
	t.Helper()
	newProvider := func() types.SymmetricKeyProvider {
		kp, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
		require.NoError(t, err)
		return kp
	}
	newBackend := func(kp types.KeyProvider) xkms.Backend {
		b, err := xkms.New(&xkms.BackendConfig{Backend: kp, CertStorage: storage.New()})
		require.NoError(t, err)
		return b
	}
	hardware := &hardwareProvider{SymmetricKeyProvider: newProvider()}
	backends := map[string]xkms.Backend{
		softwareName: newBackend(newProvider()),
		hardwareName: newBackend(hardware),
	}
	service, err := xkms.NewService(&xkms.ServiceConfig{Backends: backends, DefaultBackend: softwareName})
	require.NoError(t, err)

	registry := barriertest.NewRegistry(t)
	tenants, err := seal.NewHardwareTenantService(registry.SystemBarrier(), registry,
		slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	require.NoError(t, err)
	for _, id := range []string{tenantA, tenantB} {
		_, err := tenants.CreateTenant(as(""), id, id, qrdbsdk.TenantIsolationPrefix, testutil.NoFirstAdmin())
		require.NoError(t, err)
	}
	service.SetTenantService(tenants)

	policies, err := keypolicy.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	service.SetKeyPolicyStore(policies)
	versions, err := keyversion.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	service.SetKeyVersionStore(versions)

	client, err := embedded.New(service)
	require.NoError(t, err)
	return &testNode{client: client, service: service, backends: backends, hardware: hardware}
}

// as returns a context whose caller belongs to tenant, "" for the system one.
func as(tenant string) context.Context {
	if tenant == "" {
		tenant = qrdbsdk.SystemTenantID
	}
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "admin@" + tenant, TenantID: tenant, Roles: []string{"admin"},
	})
}

func (n *testNode) generate(t *testing.T, tenant, backend, keyID string) {
	t.Helper()
	_, err := n.client.GenerateKey(as(tenant), &transport.GenerateKeyRequest{
		Backend: backend, KeyID: keyID, KeyType: "signing", Algorithm: "ecdsa",
	})
	require.NoError(t, err)
}

// names returns the "backend/key ID" of each key.
func names(keys []HardwareKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.Backend+"/"+k.KeyID)
	}
	return out
}

// requireIncomplete asserts err is the typed refusal and that no list came
// with it.
func requireIncomplete(t *testing.T, keys []HardwareKey, err error) *IncompleteKeyListError {
	t.Helper()
	var incomplete *IncompleteKeyListError
	require.ErrorAs(t, err, &incomplete)
	assert.Nil(t, keys)
	return incomplete
}

func TestListHardwareKeys_SoftwareKeysAreNeverListed(t *testing.T) {
	node := newTestNode(t)
	for _, tenant := range []string{"", tenantA, tenantB} {
		node.generate(t, tenant, softwareName, "soft-"+tenant)
	}

	keys, err := ListHardwareKeys(as(""), node.client)
	require.NoError(t, err)
	assert.Empty(t, keys, "software keys travel in the store")

	node.generate(t, "", hardwareName, "node-key")
	node.generate(t, tenantA, hardwareName, "shared-name")
	node.generate(t, tenantB, hardwareName, "shared-name")

	keys, err = ListHardwareKeys(as(""), node.client)
	require.NoError(t, err)
	assert.Equal(t, []string{"hardware/node-key", "hardware/shared-name", "hardware/shared-name"}, names(keys))
	assert.NotEqual(t, keys[1].PublicKeyPEM, keys[2].PublicKeyPEM, "one entry for each tenant's key")
	for _, k := range keys {
		assert.NotEmpty(t, k.PublicKeyPEM)
		assert.NotEmpty(t, k.BackendType)
		assert.NotEmpty(t, k.Algorithm)
	}
}

func TestListHardwareKeys_UnlistableTenantFailsTheList(t *testing.T) {
	node := newTestNode(t)
	node.generate(t, tenantA, hardwareName, "key-a")
	node.generate(t, tenantB, hardwareName, "key-b")

	t.Run("caller bound to one tenant", func(t *testing.T) {
		keys, err := ListHardwareKeys(as(tenantA), node.client)
		requireIncomplete(t, keys, err)
		assert.ErrorIs(t, err, errNotSystemCaller)
	})

	t.Run("caller without an identity", func(t *testing.T) {
		keys, err := ListHardwareKeys(context.Background(), node.client)
		requireIncomplete(t, keys, err)
		assert.ErrorIs(t, err, errNotSystemCaller)
	})

	t.Run("tenants cannot be listed", func(t *testing.T) {
		bare := newTestNode(t)
		bare.service.SetTenantService(nil)
		keys, err := ListHardwareKeys(as(""), bare.client)
		requireIncomplete(t, keys, err)
	})
}

// restClient serves the node over REST and returns a connected client whose
// token is bound to tenant.
func (n *testNode) restClient(t *testing.T, tenant string) *rest.Transport {
	t.Helper()
	const token = "caller-token"
	server, err := restapi.NewServer(&restapi.Config{
		Backends:      n.backends,
		XKMSService:   n.service,
		Authenticator: auth.NewStaticTokenAuthenticator(token, *auth.GetIdentity(as(tenant)), boundUser{}),
	})
	require.NoError(t, err)
	srv := httptest.NewServer(server.Handler())
	t.Cleanup(srv.Close)

	client, err := rest.NewWithConfig(&transport.Config{Address: srv.URL, JWTToken: token})
	require.NoError(t, err)
	require.NoError(t, client.Connect(context.Background()))
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	return client
}

// boundUser resolves a token to the user it is bound to, unchanged.
type boundUser struct{}

func (boundUser) ResolveUser(_ context.Context, id *auth.Identity) (*auth.Identity, error) {
	return id, nil
}

// The node answers a REST client by its credential. The caller's own context
// says nothing about that credential, and the answer to a tenant's one is
// short without an error, so no remote client is taken at its word.
func TestListHardwareKeys_RemoteClientIsRefused(t *testing.T) {
	node := newTestNode(t)
	node.generate(t, tenantA, hardwareName, "key-a")
	node.generate(t, tenantB, hardwareName, "key-b")

	short, err := node.restClient(t, tenantA).ListKeys(as(""), hardwareName)
	require.NoError(t, err)
	require.Len(t, short.Keys, 1, "a tenant's credential is shown that tenant's keys alone")

	for name, tenant := range map[string]string{"tenant credential": tenantA, "system credential": ""} {
		t.Run(name, func(t *testing.T) {
			client := node.restClient(t, tenant)
			for _, ctx := range []context.Context{context.Background(), as("")} {
				keys, err := ListHardwareKeys(ctx, client)
				requireIncomplete(t, keys, err)
				assert.ErrorIs(t, err, errRemoteClient)

				missing, err := ProbeHardwareKeys(ctx, client, []HardwareKey{{Backend: hardwareName, KeyID: "key-b"}})
				requireIncomplete(t, missing, err)
				assert.ErrorIs(t, err, errRemoteClient)
			}
		})
	}
}

// remoteServicer is a service that is not the node's own, as an embedded
// client over a connection has.
type remoteServicer struct{ embedded.XKMSServicer }

func TestListHardwareKeys_EmbeddedClientOverAnotherServiceIsRefused(t *testing.T) {
	client, err := embedded.New(remoteServicer{newTestNode(t).service})
	require.NoError(t, err)
	keys, err := ListHardwareKeys(as(""), client)
	requireIncomplete(t, keys, err)
	assert.ErrorIs(t, err, errRemoteClient)
}

func TestListHardwareKeys_UnlistableBackendFailsTheList(t *testing.T) {
	node := newTestNode(t)
	node.generate(t, "", hardwareName, "node-key")
	node.hardware.listErr = errListing

	keys, err := ListHardwareKeys(as(""), node.client)
	incomplete := requireIncomplete(t, keys, err)
	assert.Equal(t, hardwareName, incomplete.Backend)
	assert.ErrorIs(t, err, errListing)
	assert.Contains(t, err.Error(), "backend "+hardwareName)

	missing, err := ProbeHardwareKeys(as(""), node.client, []HardwareKey{{Backend: hardwareName, KeyID: "node-key"}})
	requireIncomplete(t, missing, err)
}

// pagingLister answers a request for the whole key list with its first page,
// as a node that caps its answers does. mangle, when set, alters each page
// after the first.
type pagingLister struct {
	KeyLister
	mangle func(*transport.ListKeysResponse) error
}

func (l *pagingLister) ListKeys(ctx context.Context, backend string, opts ...transport.ListOption) (*transport.ListKeysResponse, error) {
	req := transport.BuildPageRequest(opts...)
	first := req.IsUnpaginated()
	if first {
		req = transport.PageRequest{Page: 1, PageSize: 2}
	}
	resp, err := l.KeyLister.ListKeys(ctx, backend, transport.WithPageRequest(req))
	if err == nil && !first && l.mangle != nil {
		err = l.mangle(resp)
	}
	return resp, err
}

func TestListHardwareKeys_PagedListingIsReadToItsEnd(t *testing.T) {
	node := newTestNode(t)
	var want []string
	for i := range 5 {
		id := fmt.Sprintf("key-%d", i)
		node.generate(t, "", hardwareName, id)
		want = append(want, hardwareName+"/"+id)
	}

	keys, err := listHardwareKeys(as(""), &pagingLister{KeyLister: node.client}, node.service)
	require.NoError(t, err)
	assert.Equal(t, want, names(keys))

	for name, mangle := range map[string]func(*transport.ListKeysResponse) error{
		"page fails":      func(*transport.ListKeysResponse) error { return errListing },
		"page is empty":   func(r *transport.ListKeysResponse) error { r.Keys = nil; return nil },
		"page repeats":    func(r *transport.ListKeysResponse) error { r.Page = 1; return nil },
		"total changes":   func(r *transport.ListKeysResponse) error { r.Total--; return nil },
		"ends too early":  func(r *transport.ListKeysResponse) error { r.HasMore = false; return nil },
		"page loses keys": func(r *transport.ListKeysResponse) error { r.Keys = r.Keys[:1]; r.HasMore = false; return nil },
	} {
		t.Run(name, func(t *testing.T) {
			keys, err := listHardwareKeys(as(""), &pagingLister{KeyLister: node.client, mangle: mangle}, node.service)
			incomplete := requireIncomplete(t, keys, err)
			assert.Equal(t, hardwareName, incomplete.Backend)
		})
	}
}

// TestReadAllPages_IsBoundByItsTotal ends a listing whose node promises another
// page forever, whether it gives a total or none.
func TestReadAllPages_IsBoundByItsTotal(t *testing.T) {
	for name, total := range map[string]int{"without a total": 0, "beyond its total": 3} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			items, err := readAllPages(func(opts ...transport.ListOption) ([]int, transport.PageResponse, error) {
				if calls++; calls > 10 {
					return nil, transport.PageResponse{}, errListing
				}
				page := max(transport.BuildPageRequest(opts...).Page, 1)
				return []int{page}, transport.PageResponse{Page: page, PageSize: 1, Total: total, HasMore: true}, nil
			})
			require.ErrorIs(t, err, errPagesDisagree)
			assert.Empty(t, items)
			assert.LessOrEqual(t, calls, total+1)
		})
	}
}

func TestProbeHardwareKeys_ReturnsTheKeysNoLongerListed(t *testing.T) {
	node := newTestNode(t)
	node.generate(t, "", hardwareName, "kept")
	node.generate(t, "", hardwareName, "lost")
	node.generate(t, tenantA, hardwareName, "shared-name")
	node.generate(t, tenantB, hardwareName, "shared-name")
	listed, err := ListHardwareKeys(as(""), node.client)
	require.NoError(t, err)

	missing, err := ProbeHardwareKeys(as(""), node.client, listed)
	require.NoError(t, err)
	assert.Empty(t, missing)

	_, err = node.client.DeleteKey(as(""), hardwareName, "lost")
	require.NoError(t, err)
	_, err = node.client.DeleteKey(as(tenantA), hardwareName, "shared-name")
	require.NoError(t, err)

	// A key only scheduled for deletion is still in the hardware.
	missing, err = ProbeHardwareKeys(as(""), node.client, listed)
	require.NoError(t, err)
	assert.Empty(t, missing)

	afterWindow := time.Now().Add(keypolicy.DefaultDeletionWindow + time.Minute)
	for _, tenant := range []string{"", tenantA} {
		purged, err := node.service.PurgeDueKeys(as(tenant), tenant, afterWindow)
		require.NoError(t, err)
		require.Len(t, purged, 1)
	}

	missing, err = ProbeHardwareKeys(as(""), node.client, listed)
	require.NoError(t, err)
	assert.Equal(t, []string{"hardware/lost", "hardware/shared-name"}, names(missing))

	// Without public keys, as gRPC lists them, the count still tells.
	bare := make([]HardwareKey, len(listed))
	for i, k := range listed {
		k.PublicKeyPEM = ""
		bare[i] = k
	}
	missing, err = ProbeHardwareKeys(as(""), node.client, bare)
	require.NoError(t, err)
	assert.Equal(t, []string{"hardware/lost", "hardware/shared-name"}, names(missing))

	// Another host's keys of the same names are not the listed keys.
	other := newTestNode(t)
	other.generate(t, "", hardwareName, "kept")
	missing, err = ProbeHardwareKeys(as(""), other.client, listed)
	require.NoError(t, err)
	assert.Equal(t, listed, missing)
}

func TestProbeHardwareKeys_RotatedKeyIsStillListed(t *testing.T) {
	node := newTestNode(t)
	node.generate(t, "", hardwareName, "k")
	before, err := ListHardwareKeys(as(""), node.client)
	require.NoError(t, err)
	require.Len(t, before, 1)

	_, err = node.client.RotateKey(as(""), &transport.RotateKeyRequest{Backend: hardwareName, KeyID: "k"})
	require.NoError(t, err)
	after, err := ListHardwareKeys(as(""), node.client)
	require.NoError(t, err)
	require.Len(t, after, 1)
	require.Greater(t, after[0].KeyVersion, before[0].KeyVersion)
	require.NotEqual(t, before[0].PublicKeyPEM, after[0].PublicKeyPEM)

	missing, err := ProbeHardwareKeys(as(""), node.client, before)
	require.NoError(t, err)
	assert.Empty(t, missing, "a later version is the wanted key rotated")
}

// A key's version only rises, so a node that lists an earlier version under
// the wanted key's name holds another key.
func TestProbeHardwareKeys_EarlierVersionIsAMissingKey(t *testing.T) {
	node := newTestNode(t)
	node.generate(t, "", hardwareName, "k")
	_, err := node.client.RotateKey(as(""), &transport.RotateKeyRequest{Backend: hardwareName, KeyID: "k"})
	require.NoError(t, err)
	want, err := ListHardwareKeys(as(""), node.client)
	require.NoError(t, err)
	require.Len(t, want, 1)

	other := newTestNode(t)
	other.generate(t, "", hardwareName, "k")
	present, err := ListHardwareKeys(as(""), other.client)
	require.NoError(t, err)
	require.Len(t, present, 1)
	require.Less(t, present[0].KeyVersion, want[0].KeyVersion)
	require.NotEqual(t, want[0].PublicKeyPEM, present[0].PublicKeyPEM)

	missing, err := ProbeHardwareKeys(as(""), other.client, want)
	require.NoError(t, err)
	assert.Equal(t, want, missing)

	want[0].PublicKeyPEM = ""
	missing, err = ProbeHardwareKeys(as(""), other.client, want)
	require.NoError(t, err)
	assert.Equal(t, want, missing, "the version tells without a public key")
}

// generateSecret generates an AES key in the hardware backend.
func (n *testNode) generateSecret(t *testing.T, keyID string) {
	t.Helper()
	_, err := n.hardware.GenerateSymmetricKey(context.Background(), &types.KeyAttributes{
		CN: keyID, KeyType: types.KeyTypeSecret, StoreType: types.StoreSoftware,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	})
	require.NoError(t, err)
}

// rotate gives tenant's hardware key a new version.
func (n *testNode) rotate(t *testing.T, tenant, keyID string) {
	t.Helper()
	_, err := n.client.RotateKey(as(tenant), &transport.RotateKeyRequest{Backend: hardwareName, KeyID: keyID})
	require.NoError(t, err)
}

// lose deletes a version's backend key behind the node's back.
func (n *testNode) lose(t *testing.T, tenant, name string) {
	t.Helper()
	keys, err := n.hardware.ListKeys(context.Background())
	require.NoError(t, err)
	for _, attrs := range keys {
		if attrs.CN == name && attrs.TenantID == tenant {
			require.NoError(t, n.hardware.DeleteKey(context.Background(), attrs))
			return
		}
	}
	require.Failf(t, "no such key", "%s of tenant %q", name, tenant)
}

func TestProbeHardwareKeys_LostCurrentVersionIsAMissingKey(t *testing.T) {
	for kind, generate := range map[string]func(*testing.T, *testNode){
		"key pair":   func(t *testing.T, n *testNode) { n.generate(t, "", hardwareName, "k") },
		"secret key": func(t *testing.T, n *testNode) { n.generateSecret(t, "k") },
	} {
		// The current version is lost with one version left, then with two.
		for rotations, lost := range map[int]string{1: "k--v2", 2: "k--v3"} {
			t.Run(kind+" "+lost, func(t *testing.T) {
				node := newTestNode(t)
				generate(t, node)
				node.generate(t, "", hardwareName, "kept")
				want, err := ListHardwareKeys(as(""), node.client)
				require.NoError(t, err)
				for range rotations {
					node.rotate(t, "", "k")
				}
				rotated, err := ListHardwareKeys(as(""), node.client)
				require.NoError(t, err)
				node.lose(t, "", lost)

				listed, err := ListHardwareKeys(as(""), node.client)
				require.NoError(t, err)
				require.Equal(t, []string{"hardware/k", "hardware/kept"}, names(listed))
				assert.True(t, listed[0].CurrentMissing)
				assert.Equal(t, uint32(rotations+1), listed[0].KeyVersion)
				assert.Empty(t, listed[0].PublicKeyPEM)
				assert.False(t, listed[1].CurrentMissing)

				for _, keys := range [][]HardwareKey{want, rotated, listed} {
					missing, err := ProbeHardwareKeys(as(""), node.client, keys)
					require.NoError(t, err)
					assert.Equal(t, []string{"hardware/k"}, names(missing))
				}
			})
		}
	}
}

// TestListHardwareKeys_KeyWithoutAVersionRecord covers a key whose version
// record is gone. Its first version is then the current one, as it is for a key
// that was never rotated. Without that version nothing tells which is current.
func TestListHardwareKeys_KeyWithoutAVersionRecord(t *testing.T) {
	node := newTestNode(t)
	node.generate(t, "", hardwareName, "k")
	node.rotate(t, "", "k")
	require.NoError(t, node.service.KeyVersionStore().Delete(as(""), "", hardwareName, "k"))

	keys, err := ListHardwareKeys(as(""), node.client)
	require.NoError(t, err)
	require.Equal(t, []string{"hardware/k"}, names(keys))
	assert.Equal(t, uint32(1), keys[0].KeyVersion)
	assert.False(t, keys[0].CurrentMissing)

	node.lose(t, "", "k")
	keys, err = ListHardwareKeys(as(""), node.client)
	incomplete := requireIncomplete(t, keys, err)
	assert.Equal(t, hardwareName, incomplete.Backend)
	require.ErrorIs(t, err, errNoVersionRecord)
	assert.ErrorContains(t, err, `"k"`)
}

// Two tenants' keys share a name and one has lost its current version: the
// listing names no tenant, so the list is refused rather than guessed.
func TestListHardwareKeys_LostKeyOfAnUnclearTenantFailsTheList(t *testing.T) {
	node := newTestNode(t)
	node.generate(t, tenantA, hardwareName, "k")
	node.generate(t, tenantB, hardwareName, "k")
	node.rotate(t, tenantA, "k")
	node.lose(t, tenantA, "k--v2")

	keys, err := ListHardwareKeys(as(""), node.client)
	requireIncomplete(t, keys, err)
	assert.ErrorIs(t, err, errLostKeyUnclear)

	node.rotate(t, tenantB, "k")
	keys, err = ListHardwareKeys(as(""), node.client)
	require.NoError(t, err, "the key without a public key at version 2 is the lost one")
	require.Len(t, keys, 2)
	assert.NotEqual(t, keys[0].CurrentMissing, keys[1].CurrentMissing)
}

func TestListHardwareKeys_TwoKeysOfOneNameFailTheList(t *testing.T) {
	for _, name := range []string{"shared", "shared--v2"} {
		t.Run(name, func(t *testing.T) {
			node := newTestNode(t)
			node.generate(t, "", hardwareName, "shared")
			node.generate(t, tenantA, hardwareName, "shared")
			_, err := ListHardwareKeys(as(""), node.client)
			require.NoError(t, err, "each tenant has its own names")

			node.generateSecret(t, name)
			keys, err := ListHardwareKeys(as(""), node.client)
			incomplete := requireIncomplete(t, keys, err)
			assert.Equal(t, hardwareName, incomplete.Backend)
			var collision *KeyNameCollisionError
			require.ErrorAs(t, err, &collision)
			assert.Equal(t, KeyNameCollisionError{KeyID: "shared"}, *collision)
			assert.Contains(t, err.Error(), `"shared"`)
		})
	}
}

// The service does not list the node's wrapping key, nor a secret key it did
// not make. No backup carries either, so the list names them.
func TestListHardwareKeys_NamesAKeyTheServiceDoesNotList(t *testing.T) {
	node := newTestNode(t)
	node.generate(t, "", hardwareName, "node-key")
	node.generateSecret(t, seal.SealKeyCN)
	node.hardware.foreign = []*types.KeyAttributes{foreignSecretKey("theirs"), foreignSecretKey("theirs--v2"), foreignSecretKey("other--v3")}

	resp, err := node.client.ListKeys(as(""), hardwareName)
	require.NoError(t, err)
	require.Len(t, resp.Keys, 1)

	keys, err := ListHardwareKeys(as(""), node.client)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		"hardware/node-key", "hardware/" + seal.SealKeyCN, "hardware/theirs", "hardware/theirs--v2", "hardware/other--v3",
	}, names(keys))
	for _, k := range keys {
		assert.False(t, k.CurrentMissing)
		assert.NotEmpty(t, k.BackendType)
		assert.NotEmpty(t, k.KeyType)
	}

	missing, err := ProbeHardwareKeys(as(""), node.client, keys)
	require.NoError(t, err)
	assert.Empty(t, missing)

	node.hardware.foreign = nil
	missing, err = ProbeHardwareKeys(as(""), node.client, keys)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"hardware/theirs", "hardware/theirs--v2", "hardware/other--v3"}, names(missing))
}

// A key the service does not list, whose name another key has, is not left
// out in silence: the list fails.
func TestListHardwareKeys_HiddenKeyOfATakenNameFailsTheList(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(*testing.T, *testNode)
		foreign []*types.KeyAttributes
		is      error
	}{
		"version name of a secret key": {
			prepare: func(t *testing.T, n *testNode) { n.generateSecret(t, "k") },
			foreign: []*types.KeyAttributes{foreignSecretKey("k--v2")},
		},
		"two foreign keys": {
			foreign: []*types.KeyAttributes{foreignSecretKey("k"), foreignSecretKey("k")},
		},
		"name of a tenant's key": {
			prepare: func(t *testing.T, n *testNode) { n.generate(t, tenantA, hardwareName, "k") },
			foreign: []*types.KeyAttributes{foreignSecretKey("k")},
			is:      errHiddenKeyUnclear,
		},
		"no name at all": {
			foreign: []*types.KeyAttributes{foreignSecretKey("")},
			is:      errUnnamedKey,
		},
	} {
		t.Run(name, func(t *testing.T) {
			node := newTestNode(t)
			if tc.prepare != nil {
				tc.prepare(t, node)
			}
			node.hardware.foreign = tc.foreign

			keys, err := ListHardwareKeys(as(""), node.client)
			requireIncomplete(t, keys, err)
			if tc.is != nil {
				assert.ErrorIs(t, err, tc.is)
				return
			}
			var collision *KeyNameCollisionError
			require.ErrorAs(t, err, &collision)
			assert.Equal(t, "k", collision.KeyID)
		})
	}
}
