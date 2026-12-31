//go:build codec_json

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

package admin

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// issuerKMS holds one tenant CA signer and certificate per key purpose, as
// the KMS ACME finalization reads them.
type issuerKMS struct {
	kms.KMSService
	signers map[kms.KeyPurpose]crypto.Signer
	certs   map[kms.KeyPurpose][]byte
}

func (k *issuerKMS) GetSigningKey(_ context.Context, _ string, purpose kms.KeyPurpose) (crypto.Signer, error) {
	if s, ok := k.signers[purpose]; ok {
		return s, nil
	}
	return nil, errors.New("no signer")
}

func (k *issuerKMS) GetCertificate(_ context.Context, _ string, purpose kms.KeyPurpose) ([]byte, error) {
	if c, ok := k.certs[purpose]; ok {
		return c, nil
	}
	return nil, errors.New("no certificate")
}

func ed25519CA(t *testing.T, cn string) (crypto.Signer, *x509.Certificate) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return key, cert
}

func saveIssuerTenant(t *testing.T, svc *TenantAwareAdminService, tenant *entities.Tenant) {
	t.Helper()
	require.NoError(t, svc.tenantDAO.Save(context.Background(), tenant))
}

// Discovery resolves a tenant's issuer as ACME finalization does: a
// tenant with no record, or an inactive one, has none (never the global
// CA), and an active record selects the CA whose certificate is read from
// KMS, not from the record (findings 5 and 6 of #3319 round 12).
func TestTenantIssuerCertificate_ResolvedAsFinalization(t *testing.T) {
	ctx := context.Background()
	svc := newTenantAwareTestService(t)
	require.NotNil(t, svc.tenantDAO)

	_, err := svc.TenantIssuerCertificate(ctx, "missing")
	require.ErrorIs(t, err, ErrNoSigningCAAvailable)
	assert.ErrorIs(t, err, ErrTenantNotFound)
	assert.ErrorIs(t, err, xkms.ErrCertNotFound, "no record is a positively absent issuer")

	recordPEM, recordCert := endorsementCAPEM(t, "record root")
	kmsSigner, kmsCert := ed25519CA(t, "kms root")
	require.NotEqual(t, recordCert.PublicKeyAlgorithm, kmsCert.PublicKeyAlgorithm)
	saveIssuerTenant(t, svc, &entities.Tenant{
		ID: "suspended", Status: entities.TenantStatusSuspended,
		RootCA: &entities.TenantRootCA{Status: entities.CAStatusActive, CertificatePEM: recordPEM},
	})
	_, err = svc.TenantIssuerCertificate(ctx, "suspended")
	require.ErrorIs(t, err, ErrNoSigningCAAvailable)
	assert.ErrorIs(t, err, ErrTenantSuspended)
	assert.ErrorIs(t, err, xkms.ErrCertNotFound, "an inactive record is a positively absent issuer")

	saveIssuerTenant(t, svc, &entities.Tenant{
		ID: "active", Status: entities.TenantStatusActive,
		RootCA: &entities.TenantRootCA{Status: entities.CAStatusActive, CertificatePEM: recordPEM},
	})
	_, err = svc.TenantIssuerCertificate(ctx, "active")
	require.ErrorIs(t, err, ErrNoSigningCAAvailable, "no KMS: finalization refuses the tenant CA")
	assert.NotErrorIs(t, err, xkms.ErrCertNotFound, "a KMS failure is no proof the issuer is absent")

	svc.kmsService = &issuerKMS{
		signers: map[kms.KeyPurpose]crypto.Signer{kms.KeyPurposeTenantRootCA: kmsSigner},
		certs:   map[kms.KeyPurpose][]byte{kms.KeyPurposeTenantRootCA: kmsCert.Raw},
	}
	cert, err := svc.TenantIssuerCertificate(ctx, "active")
	require.NoError(t, err)
	assert.True(t, cert.Equal(kmsCert), "the issuer is the KMS certificate, not the record's")

	otherSigner, _ := ed25519CA(t, "other")
	svc.kmsService = &issuerKMS{
		signers: map[kms.KeyPurpose]crypto.Signer{kms.KeyPurposeTenantRootCA: otherSigner},
		certs:   map[kms.KeyPurpose][]byte{kms.KeyPurposeTenantRootCA: kmsCert.Raw},
	}
	_, err = svc.TenantIssuerCertificate(ctx, "active")
	require.ErrorIs(t, err, ErrNoSigningCAAvailable, "a KMS certificate that does not match the signer")

	saveIssuerTenant(t, svc, &entities.Tenant{ID: "global", Status: entities.TenantStatusActive})
	_, err = svc.TenantIssuerCertificate(ctx, "global")
	require.ErrorIs(t, err, ErrNoSigningCAAvailable, "no global CA in this service")
	assert.NotErrorIs(t, err, ErrTenantNotFound)

	_, err = svc.TenantIssuerCertificate(ctx, qrdbsdk.SystemTenantID)
	require.ErrorIs(t, err, xkms.ErrNotConfigured, "the system tenant with no record: the service-wide CA signs")
	assert.NotErrorIs(t, err, xkms.ErrCertNotFound)

	// xkmsd with ACME disabled installs an admin service with no tenant
	// records: it selects no issuer, so the core CA keeps signing (finding
	// 1 of #3319 round 14).
	_, err = (&TenantAwareAdminService{}).TenantIssuerCertificate(ctx, "t")
	assert.ErrorIs(t, err, ErrNoSigningCAAvailable)
	assert.ErrorIs(t, err, xkms.ErrNotConfigured)
	assert.NotErrorIs(t, err, xkms.ErrCertNotFound)
}

// plainACMEFactory is an ACME storage factory that keeps no tenant
// records, as objstore.NewFactory, which xkmsd's ACME listener uses.
type plainACMEFactory struct{ storage.Factory }

// TestTenantIssuerCertificate_ACMEStorageWithoutTenantRecords: ACME
// enabled over a storage factory that keeps no tenant records (xkmsd's
// objstore) selects no tenant issuer, so core issuance (SignCSR,
// IssueCertificate) keeps the service-wide CA for a named tenant, as for
// the system tenant and a deployment with no ACME storage; ACME
// finalization refuses such a tenant's orders on its own (finding 1 of
// #3319 round 16, which replaces finding 3 of round 15).
func TestTenantIssuerCertificate_ACMEStorageWithoutTenantRecords(t *testing.T) {
	ctx := context.Background()
	svc := &TenantAwareAdminService{AdminService: &AdminService{storageFactory: plainACMEFactory{}}}
	_, err := svc.TenantIssuerCertificate(ctx, "tenant-a")
	require.ErrorIs(t, err, ErrNoSigningCAAvailable)
	assert.ErrorIs(t, err, xkms.ErrNotConfigured, "no tenant records: the service CA signs core issuance")
	assert.NotErrorIs(t, err, xkms.ErrCertNotFound, "a named tenant is not refused core issuance")

	_, err = svc.TenantIssuerCertificate(ctx, qrdbsdk.SystemTenantID)
	assert.ErrorIs(t, err, xkms.ErrNotConfigured, "the system tenant: the service-wide CA signs")

	_, err = (&TenantAwareAdminService{AdminService: &AdminService{}}).TenantIssuerCertificate(ctx, "tenant-a")
	assert.ErrorIs(t, err, xkms.ErrNotConfigured, "no ACME storage: ACME is disabled")
}
