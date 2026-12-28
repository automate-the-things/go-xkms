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

// Package svidtest builds what a test of a service certificate needs, out of
// the production parts: a certificate authority, tenants with their own CAs
// and the XKMSService that signs with them, over an embedded go-qrdb node.
package svidtest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TrustDomain is the SPIFFE trust domain of the authority's service.
const TrustDomain = "kms.example.com"

// Parents of a tenant's signing CA.
const (
	// ParentNone is a tenant whose root CA signs, with no intermediate.
	ParentNone = ""
	// ParentTenant is an intermediate under the tenant's own root CA.
	ParentTenant = "tenant"
	// ParentGlobal is an intermediate under the service-wide CA.
	ParentGlobal = "global"
)

// Authority is an XKMSService with a service-wide CA, and the admin service
// that gives its tenants CAs of their own.
type Authority struct {
	// Service signs; it is the process singleton until the test ends.
	Service *xkms.XKMSService
	// CA is the service-wide CA, a root.
	CA *ca.CA
	// Tenants makes and changes the tenants and their CAs.
	Tenants *admin.TenantAwareAdminService
	// Keys holds the tenants' CA keys and certificates.
	Keys *backendkms.Service

	// status is go-qrdb's tenant service, which holds each tenant's status.
	status qrdbsdk.ServiceTenantServicer
}

// New returns an authority without tenants.
func New(t *testing.T) *Authority {
	t.Helper()
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	svc := hostdeps.NewService(t)
	backend, err := svc.LookupBackend(hostdeps.BackendName)
	require.NoError(t, err)
	certs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	identity := ca.DefaultMultiIdentityCAConfig()
	identity.Identity[0].Subject.CommonName = "Service-wide Root CA"
	root, _, err := ca.NewCA(ctx, &ca.Params{
		Identity: identity.Identity,
		Config:   &ca.CAConfig{DefaultCertValidityDays: identity.GetDefaultValidityDays()},
		KeyStore: backend,
		BackendForStore: func(string, types.StoreType) (xkms.Backend, error) {
			return backend, nil
		},
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        certs,
	})
	require.NoError(t, err)
	global, ok := root.(*ca.CA)
	require.True(t, ok)

	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	cfg.Seal.Enabled = false
	node, err := qrdbnode.NewStandaloneNode(ctx, cfg, nil, serviceprincipal.Option(), qrdbnode.WithLogger(logger))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, node.Close()) })
	status := node.Services().Tenant
	ds, err := datastore.New(node.Client(), config.DatastoreConfig{Engine: "memory"},
		datastore.WithCallContext(node.ServiceContext))
	require.NoError(t, err)
	kv, err := ds.DatabaseKVStore(ctx, "tenants")
	require.NoError(t, err)
	records, err := objstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)

	keys := backendkms.NewForBackend(backend)
	tenants, err := admin.NewTenantAwareAdminService(global, records, nil, logger, "test", nil)
	require.NoError(t, err)
	tenants.SetTenantService(status)
	tenants.SetTenantCAKeys(keys)

	svc.SetCA(global)
	svc.SetSPIFFETrustDomain(TrustDomain)
	a := &Authority{Service: svc, CA: global, Tenants: tenants, Keys: keys, status: status}
	a.Restore()
	return a
}

// Tenant makes a tenant without a CA and returns its ID.
func (a *Authority) Tenant(t *testing.T, name string) string {
	t.Helper()
	ctx := context.Background()
	tenant, err := a.status.CreateTenant(ctx, name, name, qrdbsdk.TenantIsolationPrefix, testutil.NoFirstAdmin())
	require.NoError(t, err)
	require.NoError(t, a.Tenants.CreateTenantRecord(ctx, tenant.ID, name, nil))
	return tenant.ID
}

// Restore wires the authority's own parts into the service again, after a
// test replaced one.
func (a *Authority) Restore() {
	a.Service.SetTenantService(a.status)
	a.Service.SetTenantCAKeys(a.Keys)
	a.Service.SetTenantRecords(a.Tenants)
}

// Suspend suspends tenant in go-qrdb, as an administrator does.
func (a *Authority) Suspend(t *testing.T, tenant string) {
	t.Helper()
	suspended := qrdbsdk.TenantStatusSuspended
	_, err := a.status.UpdateTenant(context.Background(), tenant, qrdbsdk.TenantPatch{Status: &suspended})
	require.NoError(t, err)
}

// TenantWithCA makes a tenant with a signing CA under parent and returns its
// ID and the certificate of that CA.
func (a *Authority) TenantWithCA(t *testing.T, name, parent string) (string, *x509.Certificate) {
	t.Helper()
	ctx := context.Background()
	tenant := a.Tenant(t, name)
	caID := "root"
	if parent != ParentGlobal {
		_, err := a.Tenants.CreateTenantRootCA(ctx, tenant, admin.CreateTenantRootCARequest{
			CommonName: name + " root", KeyAlgorithm: "ECDSA",
		})
		require.NoError(t, err)
	}
	if parent != ParentNone {
		info, err := a.Tenants.CreateTenantIntermediateCA(ctx, tenant, admin.CreateTenantIntermediateCARequest{
			CommonName: name + " intermediate", ParentType: parent, KeyAlgorithm: "ECDSA", SetAsDefault: true,
		})
		require.NoError(t, err)
		caID = info.ID
	}
	cert, err := a.Keys.CACertificate(ctx, tenant, caID)
	require.NoError(t, err)
	return tenant, cert
}

// CSR is a PEM CSR for subject and the key it asks a certificate for. edit,
// when set, changes the request before it is signed.
func CSR(t *testing.T, subject pkix.Name, edit func(*x509.CertificateRequest)) ([]byte, crypto.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	req := &x509.CertificateRequest{Subject: subject}
	if edit != nil {
		edit(req)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, req, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), key.Public()
}

// Certificates parses every certificate of a PEM bundle.
func Certificates(t *testing.T, bundle []byte) []*x509.Certificate {
	t.Helper()
	var certs []*x509.Certificate
	for block, rest := pem.Decode(bundle); block != nil; block, rest = pem.Decode(rest) {
		require.Equal(t, "CERTIFICATE", block.Type)
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		certs = append(certs, cert)
	}
	return certs
}
