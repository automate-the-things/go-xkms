//go:build codec_json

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

package admin

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/auth"
	acmestorage "github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	xkmsauth "github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// singleBackendFactory returns a ca.BackendForStoreFunc that resolves every
// StoreType to the same backend — the canonical, explicit way for a fixture
// with one uniform backend to satisfy the required BackendForStore.
func singleBackendFactory(b xkms.Backend) ca.BackendForStoreFunc {
	return func(string, types.StoreType) (xkms.Backend, error) {
		return b, nil
	}
}

// createAdminUser creates a tenant-scoped AuthenticatedUser holding qrdb's
// canonical admin role.
func createAdminUser(tenantID string) *AuthenticatedUser {
	return &AuthenticatedUser{
		UserID:   "admin-user-1",
		Username: "admin",
		Email:    "admin@example.com",
		TenantID: tenantID,
		Roles:    []string{qrdbsdk.RoleNameAdmin},
		Groups:   []string{"admins"},
	}
}

// createPlatformAdminUser creates an AuthenticatedUser rooted in the reserved
// system tenant. Under qrdb's system-tenant rule this is the platform-scoped
// principal that reaches every tenant — the authority the deleted local
// "super-admin" role used to express.
func createPlatformAdminUser() *AuthenticatedUser {
	return &AuthenticatedUser{
		UserID:   "platform-admin-1",
		Username: "platformadmin",
		Email:    "platformadmin@example.com",
		TenantID: "", // normalized to the system tenant by the Authorizer
		Roles:    []string{qrdbsdk.RoleNameAdmin},
		Groups:   []string{"platform-admins"},
	}
}

// addUserToRequest publishes the authenticated user and its canonical
// auth.Identity on the request context, exactly as the auth middleware does.
func addUserToRequest(r *http.Request, user *AuthenticatedUser) *http.Request {
	return r.WithContext(withUser(r.Context(), user))
}

// newTestAuthMiddleware creates an AuthMiddleware for testing with a user of the given role
func newTestAuthMiddleware(role string) *AuthMiddleware {
	client := auth.NewMemoryClient()
	claims := &auth.TokenClaims{
		Valid:    true,
		UserID:   "test-user",
		Username: "testuser",
		TenantID: "test-tenant",
		Roles:    []string{role},
	}
	// Register the generic "test-key", the role-specific key, and the legacy
	// role-named keys the handler tests use. The legacy names ("viewer",
	// "super-admin", "endorser") no longer name roles — they are token labels
	// only — so they are registered alongside the canonical ones.
	client.AddToken("test-key", claims)
	for _, label := range []string{role, "viewer", "super-admin", "endorser", "admin", "operator", "auditor", "so"} {
		client.AddToken("test-"+strings.ToLower(strings.ReplaceAll(label, "_", "-"))+"-key", claims)
	}
	users, _ := qrdbUserResolver(&qrdbtransport.CreateUserRequest{
		TenantID: claims.TenantID,
		Username: claims.Username,
		RoleIDs:  []string{role},
	})
	return NewAuthMiddleware(client, users)
}

// newTestAuthMiddlewareInvalid creates an AuthMiddleware with no valid tokens for testing
func newTestAuthMiddlewareInvalid() *AuthMiddleware {
	client := auth.NewMemoryClient()
	return NewAuthMiddleware(client, nil)
}

// qrdbUserResolver is the go-qrdb user binding the JWT admin middleware
// takes a token's roles from (issue #2605): the production
// QRDBUserResolver over a fake go-qrdb user store holding one active user
// per request. The store is returned too, for tests that change a user.
func qrdbUserResolver(users ...*qrdbtransport.CreateUserRequest) (*xkmsauth.QRDBUserResolver, *testutil.QRDBFakeTransport) {
	store := testutil.NewQRDBFakeTransport()
	for _, u := range users {
		if u.Email == "" {
			u.WithoutEmailLoginKey = true
		}
		if _, err := store.CreateUser(context.Background(), u); err != nil {
			panic(err)
		}
	}
	return xkmsauth.NewQRDBUserResolver(store), store
}

// createTestInfrastructure creates a test CA and storage factory for testing
func createTestInfrastructure(t *testing.T) (ca.TCGCA, acmestorage.Factory, func()) {
	// Reset xkms from any previous tests
	xkmssdk.ServiceReset()

	// Create temporary directories
	tmpDir := t.TempDir()
	caDir := tmpDir + "/ca"

	// Create CA storage backends
	keyStorageBackend, err := xkmssdk.NewFileStorageBackend(caDir + "/keys")
	require.NoError(t, err)

	certStorageBackend, err := xkmssdk.NewFileStorageBackend(caDir + "/certs")
	require.NoError(t, err)

	// Create software backend for key operations. The software backend wraps
	// pkcs8 with AllowPlaintextKeys: true, which is the documented contract for
	// non-CA / passwordless test material; the raw pkcs8 backend would reject
	// the test CA's password-less root key.
	softwareBackend, err := xkmssdk.NewSoftwareBackend(&xkmssdk.SoftwareBackendConfig{
		KeyStorage: keyStorageBackend,
	})
	require.NoError(t, err)

	// Create xkms (keystore) with software backend and cert storage
	keyStore, err := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{
		Backend:     softwareBackend,
		CertStorage: certStorageBackend,
	})
	require.NoError(t, err)

	// Initialize the XKMSService with the software backend as default
	err = xkmssdk.ServiceInitialize(&xkmssdk.ServiceConfig{
		Backends: map[string]xkmssdk.ServiceBackend{
			"software": keyStore,
		},
		DefaultBackend: "software",
	})
	require.NoError(t, err)

	certStore, err := xkmssdk.NewCertStore(&xkmssdk.CertStoreConfig{
		DAOs: testutil.NewMemoryDAOFactory(),
	})
	require.NoError(t, err)

	// Build a native multi-identity (root + intermediate) CA configuration with
	// algorithm agility: each identity carries ECDSA, RSA, and Ed25519 key
	// configurations. The first KeyConfig (ECDSA) is the active signing key;
	// the remaining entries are advertised via IssuingIdentity() so callers
	// can issue with alternate algorithms.
	multiKeys := []*types.KeyConfig{
		{
			KeyAlgorithm:       types.AlgorithmECDSA,
			Hash:               types.HashSHA256,
			SignatureAlgorithm: types.SigECDSAWithSHA256,
			StoreType:          types.StoreSoftware,
			ECCConfig:          &types.ECCConfig{Curve: types.CurveP256},
		},
		{
			KeyAlgorithm:       types.AlgorithmRSA,
			Hash:               types.HashSHA256,
			SignatureAlgorithm: types.SigSHA256WithRSA,
			StoreType:          types.StoreSoftware,
			RSAConfig:          &types.RSAConfig{KeySize: 2048},
		},
		{
			KeyAlgorithm:       types.AlgorithmEd25519,
			Hash:               types.HashSHA256,
			SignatureAlgorithm: types.SigEd25519,
			StoreType:          types.StoreSoftware,
		},
	}

	multiConfig := ca.DefaultMultiIdentityCAConfigWithIntermediate()
	multiConfig.HomeDir = caDir
	multiConfig.Identity[0].Subject.CommonName = "Test Root CA"
	multiConfig.Identity[0].Subject.Organization = "Test Org"
	multiConfig.Identity[0].Keys = multiKeys
	multiConfig.Identity[1].Subject.CommonName = "Test Intermediate CA"
	multiConfig.Identity[1].Subject.Organization = "Test Org"
	multiConfig.Identity[1].Keys = multiKeys

	_, intermediate, err := ca.NewCA(context.Background(), &ca.Params{
		Identity:         multiConfig.Identity,
		Config:           &ca.CAConfig{DefaultCertValidityDays: multiConfig.GetDefaultValidityDays()},
		KeyStore:         keyStore,
		BackendForStore:  singleBackendFactory(keyStore),
		RevocationStore:  xkmsstorage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        certStore,
		ObjectStore:      qrdbstorage.NewMemoryStorage(),
	})
	require.NoError(t, err)
	testCA, ok := intermediate.(ca.TCGCA)
	require.True(t, ok, "intermediate CA must implement TCGCA")

	// Create ACME storage over the kvadapter datastore path.
	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)

	storageFactory, err := acmeobjstore.NewFactoryFromKVStore(kv)
	require.NoError(t, err)

	cleanup := func() {
		_ = xkmssdk.ServiceClose()
		_ = os.RemoveAll(tmpDir)
	}

	return testCA, storageFactory, cleanup
}

// createRootOnlyTestCA builds a single-identity root CA (no intermediate),
// so TrustedRoot() and the CA's own signer resolve to the same key pair —
// unlike the intermediate CA createTestInfrastructure returns, whose
// TrustedRoot() answers with the ultimate root's certificate while its own
// signer is the intermediate's key. Tests exercising the "global CA as
// parent" path (CreateTenantIntermediateCA's default ParentType) need a
// global CA where those two agree.
func createRootOnlyTestCA(t *testing.T) ca.TCGCA {
	t.Helper()

	xkmssdk.ServiceReset()
	t.Cleanup(func() { _ = xkmssdk.ServiceClose() })

	caDir := t.TempDir()

	keyStorageBackend, err := xkmssdk.NewFileStorageBackend(caDir + "/keys")
	require.NoError(t, err)
	certStorageBackend, err := xkmssdk.NewFileStorageBackend(caDir + "/certs")
	require.NoError(t, err)

	softwareBackend, err := xkmssdk.NewSoftwareBackend(&xkmssdk.SoftwareBackendConfig{
		KeyStorage: keyStorageBackend,
	})
	require.NoError(t, err)

	keyStore, err := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{
		Backend:     softwareBackend,
		CertStorage: certStorageBackend,
	})
	require.NoError(t, err)

	err = xkmssdk.ServiceInitialize(&xkmssdk.ServiceConfig{
		Backends: map[string]xkmssdk.ServiceBackend{
			"software": keyStore,
		},
		DefaultBackend: "software",
	})
	require.NoError(t, err)

	certStore, err := xkmssdk.NewCertStore(&xkmssdk.CertStoreConfig{
		DAOs: testutil.NewMemoryDAOFactory(),
	})
	require.NoError(t, err)

	rootConfig := ca.DefaultMultiIdentityCAConfig()
	rootConfig.Identity[0].Subject.CommonName = "Global Root CA"
	rootConfig.Identity[0].Subject.Organization = "Test Org"

	root, _, err := ca.NewCA(context.Background(), &ca.Params{
		Identity:         rootConfig.Identity,
		Config:           &ca.CAConfig{DefaultCertValidityDays: rootConfig.GetDefaultValidityDays()},
		KeyStore:         keyStore,
		BackendForStore:  singleBackendFactory(keyStore),
		RevocationStore:  xkmsstorage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        certStore,
	})
	require.NoError(t, err)

	testCA, ok := root.(ca.TCGCA)
	require.True(t, ok, "root CA must implement TCGCA")
	return testCA
}

// newTenantAwareTestService creates a TenantAwareAdminService backed by an
// in-memory TenantAwareFactory over the kvadapter datastore path, with an
// in-memory fake qrdb TenantServicer wired via SetTenantService. qrdb is the
// single tenant identity authority, so every test that exercises
// CreateTenant/GetTenant/UpdateTenant/DeleteTenant/ListTenants needs one
// wired; the tenantDAO remains available for the CA/EAB/status linkage row.
// newFirstBootTenantAwareTestService runs over a qrdb node seeded by the production first-boot path.
func newFirstBootTenantAwareTestService(t *testing.T) (*TenantAwareAdminService, *testutil.FirstBootNode) {
	t.Helper()

	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)

	factory, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv, withTestBindingKeys(t))
	require.NoError(t, err)

	node, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)

	svc := mustTenantAwareAdminService(t, nil, factory, node.Client(), slog.Default(), "1.0.0")
	svc.SetTenantService(newFakeTenantServicer())
	return svc, node
}

func newTenantAwareTestService(t *testing.T) *TenantAwareAdminService {
	t.Helper()

	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)

	factory, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv, withTestBindingKeys(t))
	require.NoError(t, err)

	logger := slog.Default()
	qrdbSvc := newTestQRDB(t)

	svc := mustTenantAwareAdminService(t, nil, factory, qrdbSvc, logger, "1.0.0")
	svc.SetTenantService(newFakeTenantServicer())
	return svc
}
