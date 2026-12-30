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

package client

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// tenantRootKMS holds one tenant root CA signer and its certificate.
type tenantRootKMS struct {
	kms.KMSService
	signer crypto.Signer
	cert   *x509.Certificate
}

func (k *tenantRootKMS) GetSigningKey(context.Context, string, kms.KeyPurpose) (crypto.Signer, error) {
	return k.signer, nil
}

func (k *tenantRootKMS) GetCertificate(context.Context, string, kms.KeyPurpose) ([]byte, error) {
	return k.cert.Raw, nil
}

// TestNew_MultiTenantAdminResolvesIssuerFromConfiguredKMS: the tenant-aware
// admin service New builds receives the KMS WithKMSService configures, so
// a tenant with its own CA resolves its issuer from that KMS, as ACME
// finalization does (finding 2 of #3319 round 13).
func TestNew_MultiTenantAdminResolvesIssuerFromConfiguredKMS(t *testing.T) {
	ctx := context.Background()
	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	factory, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)

	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tenant root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(factory),
		WithQRDB(newTestQRDB(t)),
		WithMultiTenant(),
		WithKMSService(&tenantRootKMS{signer: key, cert: cert}),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	svc, ok := tca.AdminService().(*admin.TenantAwareAdminService)
	require.True(t, ok)

	tenants, err := factory.TenantDAO()
	require.NoError(t, err)
	require.NoError(t, tenants.Save(ctx, &entities.Tenant{
		ID: "tenant-a", Status: entities.TenantStatusActive,
		RootCA: &entities.TenantRootCA{Status: entities.CAStatusActive},
	}))
	got, err := svc.TenantIssuerCertificate(ctx, "tenant-a")
	require.NoError(t, err)
	assert.True(t, got.Equal(cert), "the issuer is read from the configured KMS")
}
