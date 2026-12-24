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
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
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
// listErr, when set, fails its key listing.
type hardwareProvider struct {
	types.SymmetricKeyProvider
	listErr error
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
	return p.SymmetricKeyProvider.ListKeys(ctx)
}

// testNode is a real XKMSService behind the embedded client, with a software
// backend, a hardware-declaring one and two tenants.
type testNode struct {
	client   *embedded.Transport
	service  *xkms.XKMSService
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
	service, err := xkms.NewService(&xkms.ServiceConfig{
		Backends: map[string]xkms.Backend{
			softwareName: newBackend(newProvider()),
			hardwareName: newBackend(hardware),
		},
		DefaultBackend: softwareName,
	})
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

	client, err := embedded.New(service)
	require.NoError(t, err)
	return &testNode{client: client, service: service, hardware: hardware}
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
	})

	t.Run("tenant the node does not serve", func(t *testing.T) {
		keys, err := ListHardwareKeys(as(""), &refusingTenantLister{KeyLister: node.client, tenant: tenantB})
		incomplete := requireIncomplete(t, keys, err)
		assert.Equal(t, tenantB, incomplete.Tenant)
		assert.Contains(t, err.Error(), "pool_unavailable")
	})

	t.Run("tenants cannot be listed", func(t *testing.T) {
		bare := newTestNode(t)
		bare.service.SetTenantService(nil)
		keys, err := ListHardwareKeys(as(""), bare.client)
		requireIncomplete(t, keys, err)
	})
}

// refusingTenantLister marks one tenant of the real listing as not served.
type refusingTenantLister struct {
	KeyLister
	tenant string
}

func (l *refusingTenantLister) ListTenants(ctx context.Context) (*transport.ListTenantsResponse, error) {
	resp, err := l.KeyLister.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	for i := range resp.Tenants {
		if resp.Tenants[i].ID == l.tenant {
			resp.Tenants[i].Refusal = &qrdbtransport.TenantRefusal{Code: "pool_unavailable", Message: "volume pool is offline"}
		}
	}
	return resp, nil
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

	keys, err := ListHardwareKeys(as(""), &pagingLister{KeyLister: node.client})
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
			keys, err := ListHardwareKeys(as(""), &pagingLister{KeyLister: node.client, mangle: mangle})
			incomplete := requireIncomplete(t, keys, err)
			assert.Equal(t, hardwareName, incomplete.Backend)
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
	want := HardwareKey{Backend: hardwareName, KeyID: "k", KeyVersion: 1, PublicKeyPEM: "one"}
	rotated := want
	rotated.KeyVersion, rotated.PublicKeyPEM = 2, "two"
	assert.True(t, compatibleKey(&want, &rotated))
	rotated.KeyVersion = 1
	assert.False(t, compatibleKey(&want, &rotated))
}
