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

package admin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// tenantCARestartFixture holds everything that outlives a process: the key
// and certificate storage behind the backend, the tenant record store and
// the qrdb client. lifetime builds a fresh admin service and a fresh backend
// over that storage, as xkmsd does at start.
type tenantCARestartFixture struct {
	keyStorage  storage.Backend
	certStorage storage.Backend
	factory     *acmeobjstore.TenantAwareFactory
	qrdb        QRDBClient
}

func newTenantCARestartFixture(t *testing.T) *tenantCARestartFixture {
	t.Helper()
	kv, err := kvadapter.New(storage.NewMemory())
	require.NoError(t, err)
	factory, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv, withTestBindingKeys(t))
	require.NoError(t, err)
	return &tenantCARestartFixture{
		keyStorage:  storage.New(),
		certStorage: storage.New(),
		factory:     factory,
		qrdb:        newTestQRDB(t),
	}
}

func (f *tenantCARestartFixture) lifetime(t *testing.T) (*TenantAwareAdminService, *backendkms.Service) {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: f.keyStorage})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: f.certStorage})
	require.NoError(t, err)
	keys := backendkms.NewForBackend(base)

	svc, err := NewTenantAwareAdminService(nil, f.factory, f.qrdb, slog.Default(), "1.0.0", nil)
	require.NoError(t, err)
	svc.SetTenantService(newFakeTenantServicer())
	svc.SetTenantCAKeys(keys)
	return svc, keys
}

func assertSignsFor(t *testing.T, signer crypto.Signer, cert *x509.Certificate) {
	t.Helper()
	digest := sha256.Sum256([]byte("tenant CA signs after restart"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok, "certificate key is %T", cert.PublicKey)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], sig), "signature does not verify against the CA certificate")
}

// TestTenantCA_SignsAfterRestart: a tenant root and intermediate made in one
// process lifetime sign in the next one, with keys loaded from the backend.
func TestTenantCA_SignsAfterRestart(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-restart"

	svc, _ := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Restart"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Restart Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	intCA, err := svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Restart Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA", SetAsDefault: true,
	})
	require.NoError(t, err)

	// Restart: new backend over the same storage, new admin service.
	svc2, keys2 := f.lifetime(t)
	signer, cert, err := svc2.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	assert.Equal(t, "Restart Issuing", cert.Subject.CommonName)
	assertSignsFor(t, signer, cert)

	// The key service the handlers read holds the same CA.
	kmsSigner, err := keys2.CASigner(ctx, tenantID, intCA.ID)
	require.NoError(t, err)
	kmsCert, err := keys2.CACertificate(ctx, tenantID, intCA.ID)
	require.NoError(t, err)
	assert.Equal(t, cert.Raw, kmsCert.Raw)
	assertSignsFor(t, kmsSigner, kmsCert)

	// A second intermediate under the reloaded root can still be issued.
	_, err = svc2.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "After Restart", ParentType: "tenant", KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err)
}

// TestTenantCA_TwoIntermediatesTwoKeys: each intermediate of a tenant has its
// own key in the backend, addressed by CA ID.
func TestTenantCA_TwoIntermediatesTwoKeys(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-two-ints"

	svc, keys := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Two"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Two Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	int1, err := svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Int One", ParentType: "tenant", KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err)
	int2, err := svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Int Two", ParentType: "tenant", KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err)
	require.NotEqual(t, int1.ID, int2.ID)

	s1, err := keys.CASigner(ctx, tenantID, int1.ID)
	require.NoError(t, err)
	s2, err := keys.CASigner(ctx, tenantID, int2.ID)
	require.NoError(t, err)
	p1, ok := s1.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.False(t, p1.Equal(s2.Public()), "two intermediates share one key")

	c1, err := keys.CACertificate(ctx, tenantID, int1.ID)
	require.NoError(t, err)
	c2, err := keys.CACertificate(ctx, tenantID, int2.ID)
	require.NoError(t, err)
	assert.Equal(t, "Int One", c1.Subject.CommonName)
	assert.Equal(t, "Int Two", c2.Subject.CommonName)
	assertSignsFor(t, s1, c1)
	assertSignsFor(t, s2, c2)

	// Both survive a restart under their own IDs.
	svc2, _ := f.lifetime(t)
	require.NoError(t, svc2.SetTenantDefaultIntermediateCA(ctx, tenantID, int2.ID))
	_, cert, err := svc2.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	assert.Equal(t, "Int Two", cert.Subject.CommonName)
	require.NoError(t, svc2.SetTenantDefaultIntermediateCA(ctx, tenantID, int1.ID))
	_, cert, err = svc2.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	assert.Equal(t, "Int One", cert.Subject.CommonName)
}

// failingCAKeys is a key service whose certificate store fails.
type failingCAKeys struct {
	kms.TenantCAKeys
}

var errCertStoreDown = errors.New("certificate store down")

func (failingCAKeys) StoreCACertificate(context.Context, string, string, *x509.Certificate) error {
	return errCertStoreDown
}

// TestTenantCA_StoreFailureRefused: a CA whose key or certificate cannot be
// saved in the backend is refused, not kept in memory with a warning.
func TestTenantCA_StoreFailureRefused(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-store-fails"

	svc, keys := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Store Fails"})
	require.NoError(t, err)
	svc.SetTenantCAKeys(failingCAKeys{TenantCAKeys: keys})

	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Refused Root", KeyAlgorithm: "ECDSA"})
	require.Error(t, err)
	assert.ErrorIs(t, err, errCertStoreDown)

	_, _, err = svc.GetTenantSigningCA(ctx, tenantID)
	assert.ErrorIs(t, err, ErrNoSigningCAAvailable, "a refused CA must not sign")

	// Without a key service no tenant CA key is made at all.
	bare, err := NewTenantAwareAdminService(nil, f.factory, f.qrdb, slog.Default(), "1.0.0", nil)
	require.NoError(t, err)
	_, err = bare.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "No Keys", KeyAlgorithm: "ECDSA"})
	assert.ErrorIs(t, err, ErrTenantCAKeysNotConfigured)
}

// TestTenantCA_MissingKeyIsReplaced: a tenant whose record names CAs with no
// key in the key service, as every tenant CA made before the keys lived in a
// backend, can list and inspect its CAs and create them again; until it
// does, it refuses to sign rather than sign under the global CA.
func TestTenantCA_MissingKeyIsReplaced(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-missing-keys"

	svc, _ := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Missing"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Old Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	oldInt, err := svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Old Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA", SetAsDefault: true,
	})
	require.NoError(t, err)

	// The keys and certificates are gone; the tenant record still names
	// the root and the intermediate.
	f.keyStorage, f.certStorage = storage.New(), storage.New()
	svc2, keys2 := f.lifetime(t)

	_, _, err = svc2.GetTenantSigningCA(ctx, tenantID)
	assert.ErrorIs(t, err, ErrTenantCAKeyMissing, "a tenant with missing CA keys must not sign")

	status, err := svc2.GetTenantCAStatus(ctx, tenantID)
	require.NoError(t, err)
	assert.Nil(t, status.RootCA)
	assert.False(t, status.CanIssueCerts)
	ints, err := svc2.ListTenantIntermediateCAs(ctx, tenantID)
	require.NoError(t, err)
	assert.Empty(t, ints)
	assert.Error(t, svc2.SetTenantDefaultIntermediateCA(ctx, tenantID, oldInt.ID),
		"an intermediate with no key cannot be the default")

	// The CAs are created again and sign.
	_, err = svc2.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "New Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	_, err = svc2.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "New Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA", SetAsDefault: true,
	})
	require.NoError(t, err)
	signer, cert, err := svc2.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	assert.Equal(t, "New Issuing", cert.Subject.CommonName)
	assertSignsFor(t, signer, cert)

	// And in the next lifetime, the old intermediate is still skipped while
	// the new CAs load.
	svc3, _ := f.lifetime(t)
	_, cert, err = svc3.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	assert.Equal(t, "New Issuing", cert.Subject.CommonName)
	_, err = keys2.CASigner(ctx, tenantID, oldInt.ID)
	assert.ErrorIs(t, err, kms.ErrKeyNotFound)
}

// unreadableCAKeys is a key service whose certificate reads fail.
type unreadableCAKeys struct {
	kms.TenantCAKeys
}

var errCertReadDown = errors.New("certificate read down")

func (unreadableCAKeys) CACertificate(context.Context, string, string) (*x509.Certificate, error) {
	return nil, errCertReadDown
}

// TestTenantCA_UnreadableKeyRefused: a key service that fails to read a CA,
// as opposed to not holding it, refuses every tenant CA operation.
func TestTenantCA_UnreadableKeyRefused(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-unreadable"

	svc, _ := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Unreadable"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	svc2, keys2 := f.lifetime(t)
	svc2.SetTenantCAKeys(unreadableCAKeys{TenantCAKeys: keys2})
	_, _, err = svc2.GetTenantSigningCA(ctx, tenantID)
	assert.ErrorIs(t, err, errCertReadDown)
	_, err = svc2.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Again", KeyAlgorithm: "ECDSA"})
	assert.ErrorIs(t, err, errCertReadDown)
}

// TestTenantCA_DeleteTenantRemovesKeys: deleting a tenant removes its root
// and intermediate keys and certificates from the backend, so a tenant made
// again under the same ID creates its root afresh.
func TestTenantCA_DeleteTenantRemovesKeys(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-deleted"

	tenants := newFakeTenantServicer()
	svc, _ := f.lifetime(t)
	svc.SetTenantService(tenants)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Deleted"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Gone Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	intCA, err := svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Gone Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err)

	// Deleted from a fresh lifetime, whose cache holds nothing yet.
	svc2, keys2 := f.lifetime(t)
	svc2.SetTenantService(tenants)
	require.NoError(t, svc2.DeleteTenant(ctx, tenantID))
	for _, caID := range []string{kms.TenantRootCAID, intCA.ID} {
		_, err = keys2.CASigner(ctx, tenantID, caID)
		assert.ErrorIs(t, err, kms.ErrKeyNotFound, "CA %s key outlived its tenant", caID)
		_, err = keys2.CACertificate(ctx, tenantID, caID)
		assert.ErrorIs(t, err, kms.ErrNotFound, "CA %s certificate outlived its tenant", caID)
	}

	_, err = svc2.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Again"})
	require.NoError(t, err)
	_, err = svc2.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Again Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
}

// refusingDeleteTenants is a tenant service whose deletion fails, as a
// go-qrdb delete that does not commit.
type refusingDeleteTenants struct {
	*fakeTenantServicer
}

var errTenantDeleteDown = errors.New("tenant delete did not commit")

func (r refusingDeleteTenants) DeleteTenant(context.Context, string) error {
	return errTenantDeleteDown
}

// A tenant whose deletion fails in go-qrdb is still live: its CA keys and
// certificates survive, and its CAs still sign.
func TestTenantCA_FailedDeleteKeepsKeys(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-kept"

	tenants := newFakeTenantServicer()
	svc, keys := f.lifetime(t)
	svc.SetTenantService(tenants)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Kept"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Kept Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	intCA, err := svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Kept Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err)

	svc.SetTenantService(refusingDeleteTenants{tenants})
	require.Error(t, svc.DeleteTenant(ctx, tenantID))
	for _, caID := range []string{kms.TenantRootCAID, intCA.ID} {
		_, err = keys.CASigner(ctx, tenantID, caID)
		assert.NoError(t, err, "CA %s key released by a delete that failed", caID)
		_, err = keys.CACertificate(ctx, tenantID, caID)
		assert.NoError(t, err, "CA %s certificate released by a delete that failed", caID)
	}
	_, err = svc.GetTenantIntermediateCA(ctx, tenantID, intCA.ID)
	assert.NoError(t, err, "a live tenant's intermediate CA must stay readable")
}

// committedDeleteFailsCleanup is a tenant service whose deletion commits and
// then reports an error from its cleanup, as go-qrdb's RemoveTenant of the
// login keys after the identity is gone.
type committedDeleteFailsCleanup struct {
	*fakeTenantServicer
}

func (c committedDeleteFailsCleanup) DeleteTenant(ctx context.Context, tenantID string) error {
	if err := c.fakeTenantServicer.DeleteTenant(ctx, tenantID); err != nil {
		return err
	}
	return errTenantDeleteDown
}

// A tenant whose deletion committed in go-qrdb before its cleanup failed is
// released all the same by the admin path: its CA keys and its record go.
func TestTenantCA_CommittedDeleteWithCleanupErrorReleases(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-committed"

	tenants := newFakeTenantServicer()
	svc, keys := f.lifetime(t)
	svc.SetTenantService(tenants)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Committed"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Committed Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	svc.SetTenantService(committedDeleteFailsCleanup{tenants})
	require.Error(t, svc.DeleteTenant(ctx, tenantID), "the cleanup error is still reported")
	_, err = keys.CASigner(ctx, tenantID, kms.TenantRootCAID)
	assert.ErrorIs(t, err, kms.ErrKeyNotFound, "a committed delete kept the root CA key")
	record, err := svc.TenantRecord(ctx, tenantID)
	require.NoError(t, err)
	assert.Nil(t, record, "a committed delete kept the tenant record")
}

// An intermediate CA's purpose becomes part of its backend key name, so a
// purpose with a separator, or any character outside the strict set, is
// refused before a key is made; a purpose of the set is accepted.
func TestTenantCA_IntermediatePurposeStrictCharset(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-purpose"

	svc, keys := f.lifetime(t)
	svc.SetTenantService(newFakeTenantServicer())
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Purpose"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Purpose Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	for _, purpose := range []string{"x/tenant-ca-1-a-root", "a:b", "a.b", "a b", "../root", strings.Repeat("a", 65)} {
		_, err := svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
			CommonName: "Bad Purpose", ParentType: "tenant", KeyAlgorithm: "ECDSA", Purpose: purpose,
		})
		require.ErrorContains(t, err, "invalid input - purpose", "purpose %q", purpose)
	}
	listed, err := keys.ListSigningKeys(ctx, tenantID)
	require.NoError(t, err)
	assert.Len(t, listed, 1, "a refused purpose must make no key")

	intCA, err := svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Good Purpose", ParentType: "tenant", KeyAlgorithm: "ECDSA", Purpose: entities.CAPurposeServerAuth,
	})
	require.NoError(t, err)
	assert.Equal(t, entities.CAPurposeServerAuth, intCA.Purpose)
}
