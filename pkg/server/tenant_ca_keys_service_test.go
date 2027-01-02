// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/internal/leaselock/leaselocktest"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmpolicytest"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestTenantCAKeys_OneInstanceForACMEAndXKMSService: the server builds one
// tenant CA key service over its default backend; the instance handed to the
// ACME admin service and ACME handlers is the one XKMSService holds, so a
// tenant CA made through ACME admin signs through XKMSService.
func TestTenantCAKeys_OneInstanceForACMEAndXKMSService(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	srv, err := New(qrdbBarrierConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Shutdown() })

	keys := srv.TenantCAKeys()
	require.NotNil(t, keys)
	assert.Same(t, keys, srv.TenantCAKeys(), "the server builds the key service once")

	svc := srv.XKMSService()
	require.NotNil(t, svc)
	require.NotNil(t, svc.TenantCAKeys(), "XKMSService holds the tenant CA key service")
	assert.Same(t, keys, svc.TenantCAKeys(), "XKMSService holds the server's instance")

	ctx := context.Background()
	const tenantID = "tenant-one-instance"
	// A tenant CA is made only in a tenant record it is listed in.
	kv, err := kvadapter.New(storage.NewMemory())
	require.NoError(t, err)
	records, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)
	tenants, err := admin.NewTenantAwareAdminService(nil, records, nil, slog.Default(), "test", nil)
	require.NoError(t, err)
	tenants.SetTenantCAKeys(keys)
	require.NoError(t, tenants.CreateTenantRecord(ctx, tenantID, "One Instance", nil))
	_, err = tenants.CreateTenantRootCA(ctx, tenantID, admin.CreateTenantRootCARequest{CommonName: "One Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	signer, err := svc.TenantCAKeys().CASigner(ctx, tenantID, "root")
	require.NoError(t, err)
	cert, err := svc.TenantCAKeys().CACertificate(ctx, tenantID, "root")
	require.NoError(t, err)
	assert.Equal(t, "One Root", cert.Subject.CommonName)

	digest := sha256.Sum256([]byte("one instance"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], sig))
}

// Two backends of one type are told apart by the name they are configured
// under: a key recorded in the one is not looked for in the other.
func TestTenantCAKeys_DefaultBackendChanged(t *testing.T) {
	_, first := newTenantCAKeyTestFactory(t)
	_, second := newTenantCAKeyTestFactory(t)
	srv := &Server{
		config:   &config.Config{Default: "first", Datastore: config.DatastoreConfig{Mode: "standalone"}},
		backends: map[string]xkms.Backend{"first": first, "second": second},
	}
	var keys kms.InspectionCAKeys = srv.TenantCAKeys()
	destroy := func() error {
		return keys.DeleteNonExportableCAKey(context.Background(), "acme", "inspection-1", "software:first@standalone", "ECDSA-P-256", "")
	}
	require.NoError(t, destroy(), "the backend at hand holds no such key")
	srv.config.Default = "second"
	require.ErrorIs(t, destroy(), kms.ErrKeyBackendChanged)
}

// A server names itself to the key service where its records may be read by
// others, and says nothing where it cannot tell itself from them.
func TestTenantCAKeys_KeyOwner(t *testing.T) {
	owner := func(mode string, clustered bool) string {
		return namedKeyBackend{server: &Server{config: &config.Config{
			Datastore: config.DatastoreConfig{Mode: mode},
			Cluster:   config.ClusterConfig{Enabled: clustered, NodeID: 7},
		}}}.KeyOwner()
	}
	assert.Equal(t, "standalone", owner("standalone", false))
	assert.Equal(t, "node-7", owner("standalone", true))
	assert.Empty(t, owner("remote", false))
	assert.Empty(t, namedKeyBackend{server: &Server{}}.KeyOwner())
}

// Servers that share a remote datastore each keep a name of their own: the same
// after a restart, another one on another server, and none where it cannot be
// kept or read back.
func TestTenantCAKeys_KeyOwnerRemote(t *testing.T) {
	owner := func(dir string) string {
		return namedKeyBackend{server: &Server{config: &config.Config{
			Datastore: config.DatastoreConfig{Mode: "remote", Path: dir},
		}}}.KeyOwner()
	}
	dir := filepath.Join(t.TempDir(), "data")
	names := make([]string, 8)
	var starts sync.WaitGroup
	for i := range names {
		starts.Go(func() { names[i] = owner(dir) })
	}
	starts.Wait()
	require.NotEmpty(t, names[0])
	for _, name := range names {
		assert.Equal(t, names[0], name, "every process of the server uses the first name")
	}
	assert.Equal(t, names[0], owner(dir), "the name outlives the process")
	assert.NotEqual(t, names[0], owner(t.TempDir()), "another server has another name")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "only the name is left in the directory")

	require.NoError(t, os.WriteFile(filepath.Join(dir, serverNameFile), []byte("cut"), 0o600))
	assert.Empty(t, owner(dir), "a damaged name is not replaced by a new one")
	blocked := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocked, nil, 0o600))
	assert.Empty(t, owner(blocked))
}

// The key service is offered the TPM a tenant's keys are made in, and none
// where tenants have none.
func TestTenantCAKeys_TenantTPM(t *testing.T) {
	ctx := context.Background()
	tpm, release, err := namedKeyBackend{server: &Server{}}.TenantTPM(ctx, "acme")
	require.NoError(t, err)
	assert.Nil(t, tpm)
	assert.Nil(t, release)

	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	policies, registry := tpmpolicytest.NewOffline(t)
	backend := namedKeyBackend{Backend: base, server: &Server{tpmPolicies: policies}}
	tpm, release, err = backend.TenantTPM(ctx, "acme")
	require.NoError(t, err)
	assert.Nil(t, tpm, "a backend without a TPM has none for the tenant")
	assert.Nil(t, release)

	require.NoError(t, policies.SetMode(ctx, "acme", tpmpolicy.ModeNone, nil))
	_, _, err = backend.TenantTPM(ctx, "acme")
	require.ErrorIs(t, err, tpmpolicy.ErrTPMModeNone, "a tenant that may use no TPM is refused, not answered with none")

	// The virtual TPM of this tenant cannot be opened: its record holds no secrets.
	require.NoError(t, registry.PutScope(ctx, &tpmpolicy.Scope{Tenant: "beta", Mode: tpmpolicy.ModeVTPM}))
	tpm, release, err = backend.TenantTPM(ctx, "beta")
	require.Error(t, err, "the backend's TPM does not answer for a tenant that has its own")
	assert.Nil(t, tpm)
	assert.Nil(t, release)
}

// Two replicas over one lease service hold a tenant's lifecycle lock one after
// the other. A tenant service whose key factory is not bound refuses it.
func TestTenantLifecycleLock_AcrossReplicas(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Shutdown() })
	base, err := xkms.DefaultBackend()
	require.NoError(t, err)

	ctx, leases := context.Background(), leaselocktest.New()
	replica := func() *provisioningTenantService {
		f := newTenantCAKeyFactory()
		require.NoError(t, f.Bind(base, storage.New(), leases))
		return &provisioningTenantService{keys: f}
	}
	first, second := replica(), replica()
	held, err := first.LockTenantLifecycle(ctx, "acme")
	require.NoError(t, err)
	require.NoError(t, held.Confirm(ctx))

	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	_, err = second.LockTenantLifecycle(short, "acme")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	elsewhere, err := second.LockTenantLifecycle(ctx, "other")
	require.NoError(t, err, "another tenant's lock is its own")
	require.NoError(t, elsewhere.Unlock(ctx))

	require.NoError(t, held.Unlock(ctx))
	held, err = second.LockTenantLifecycle(ctx, "acme")
	require.NoError(t, err)
	require.NoError(t, held.Unlock(ctx))

	_, err = (&provisioningTenantService{keys: newTenantCAKeyFactory()}).LockTenantLifecycle(ctx, "acme")
	require.ErrorIs(t, err, errTenantCAKeyFactoryUnbound)
	_, err = (&provisioningTenantService{}).LockTenantLifecycle(ctx, "acme")
	require.ErrorIs(t, err, errTenantCAKeyFactoryUnbound)

	require.NotNil(t, srv.TenantService(), "the server adopts the node's tenant service")
	_, ok := srv.TenantService().(xkms.TenantLifecycleLocker)
	assert.True(t, ok, "the server's tenant service offers the lock")
}

// A clustered node whose tenants' login CA keys are go-qrdb's own has the lock
// of every replica too, and none rather than one of its own process.
func TestTenantLifecycleLock_ClusterWithoutKeyFactory(t *testing.T) {
	ctx, leases := context.Background(), leaselocktest.New()
	srv := &Server{config: &config.Config{Cluster: config.ClusterConfig{Enabled: true}}}
	srv.adoptTenantService(&provisioningTenantService{})
	first, ok := srv.TenantService().(*clusterTenantService)
	require.True(t, ok)
	_, err := first.LockTenantLifecycle(ctx, "acme")
	require.ErrorIs(t, err, errNoClusterLeases, "a clustered node without a lease service refuses")

	shared := func() (leaselock.Leases, error) { return leases, nil }
	first.leases = shared
	second := &clusterTenantService{leases: shared}
	held, err := first.LockTenantLifecycle(ctx, "acme")
	require.NoError(t, err)
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	_, err = second.LockTenantLifecycle(short, "acme")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, held.Unlock(ctx))
	held, err = second.LockTenantLifecycle(ctx, "acme")
	require.NoError(t, err)
	require.NoError(t, held.Unlock(ctx))

	second = &clusterTenantService{leases: func() (leaselock.Leases, error) { return nil, nil }}
	_, err = second.LockTenantLifecycle(ctx, "acme")
	require.ErrorIs(t, err, errNoClusterLeases)
}
