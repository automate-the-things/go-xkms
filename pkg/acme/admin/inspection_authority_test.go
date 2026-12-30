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

//go:build codec_json

// callerCtx and the tenant CA fixtures live in files gated on codec_json; this
// file carries the same tag.
package admin

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const inspectedTenant = "tenant-inspected"

// sealedProvider is a software provider that reports every key as
// non-exportable, as a PKCS#11 token does.
type sealedProvider struct{ types.KeyProvider }

func (sealedProvider) KeyCustody(context.Context, *types.KeyAttributes) (types.KeyCustodyReport, error) {
	return types.KeyCustodyReport{StorageClass: types.StorageSoftware, Exportability: types.KeyNonExportable}, nil
}

// inspectionFixture is one tenant record store and one key backend, which any
// number of admin services (replicas) share.
type inspectionFixture struct {
	*tenantCARestartFixture
	base xkms.Backend
	keys *backendkms.Service
}

func newInspectionFixture(t *testing.T) *inspectionFixture {
	t.Helper()
	f := newTenantCARestartFixture(t)
	provider, err := software.NewBackend(&software.Config{KeyStorage: f.keyStorage})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: sealedProvider{provider}, CertStorage: f.certStorage})
	require.NoError(t, err)
	return &inspectionFixture{tenantCARestartFixture: f, base: base, keys: backendkms.NewForBackend(base)}
}

// replica returns an admin service over the shared stores.
func (f *inspectionFixture) replica(t *testing.T) *TenantAwareAdminService {
	t.Helper()
	svc, err := NewTenantAwareAdminService(nil, f.factory, f.qrdb, slog.Default(), "1.0.0", nil)
	require.NoError(t, err)
	svc.SetTenantCAKeys(f.keys)
	svc.SetIssuerSignaturePolicy(func(context.Context, string, *x509.Certificate) error { return nil })
	return svc
}

func (f *inspectionFixture) keyCount(t *testing.T) int {
	t.Helper()
	keys, err := f.base.ListKeys(context.Background())
	require.NoError(t, err)
	return len(keys)
}

func tenantRecord(t *testing.T, svc *TenantAwareAdminService, tenantID string) *entities.Tenant {
	t.Helper()
	record, err := svc.tenantDAO.Get(context.Background(), entities.StringToEntityID(tenantID))
	require.NoError(t, err)
	return record
}

func parseInspectionCert(t *testing.T, info *InspectionCAInfo) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(info.CertificatePEM))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}

func TestInspectionCA_CreateReadDestroy(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)

	_, err := svc.GetInspectionCA(ctx, inspectedTenant)
	require.ErrorIs(t, err, ErrInspectionCANotFound)
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), ErrInspectionCANotFound)

	made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "Outbound Inspection"})
	require.NoError(t, err)
	assert.Equal(t, entities.CAStatusActive, made.Status)
	assert.Equal(t, "ECDSA-P-256", made.KeyAlgorithm)

	cert := parseInspectionCert(t, made)
	require.NoError(t, cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature), "self-signed")
	assert.Equal(t, []string{inspectedTenant}, cert.Subject.OrganizationalUnit)
	assert.True(t, cert.IsCA)
	assert.Equal(t, 1, cert.MaxPathLen)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, cert.ExtKeyUsage)
	assert.Equal(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, cert.KeyUsage)
	assert.Equal(t, made.SerialNumber, cert.SerialNumber.String())
	assert.WithinDuration(t, time.Now().AddDate(5, 0, 0), cert.NotAfter, 48*time.Hour)

	// Another replica reads the same authority, and refuses a second one.
	other := f.replica(t)
	read, err := other.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, made.CertificatePEM, read.CertificatePEM)
	_, err = other.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "Second"})
	require.ErrorIs(t, err, ErrInspectionCAExists)
	assert.Equal(t, 1, f.keyCount(t))

	signer, err := f.keys.CASigner(ctx, inspectedTenant, made.ID)
	require.NoError(t, err)
	assertSignsFor(t, signer, cert)

	// Destroyed: revoked in the record, its key gone, its signers dead.
	require.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant))
	_, err = svc.GetInspectionCA(ctx, inspectedTenant)
	require.ErrorIs(t, err, ErrInspectionCANotFound)
	assert.Zero(t, f.keyCount(t))
	_, err = signer.Sign(rand.Reader, make([]byte, 32), crypto.SHA256)
	require.ErrorIs(t, err, kms.ErrKeyNotFound)
	_, err = f.keys.CACertificate(ctx, inspectedTenant, made.ID)
	require.ErrorIs(t, err, kms.ErrNotFound)
	revoked := tenantRecord(t, svc, inspectedTenant).RevokedInspectionCAs
	require.Len(t, revoked, 1)
	assert.Equal(t, made.SerialNumber, revoked[0].SerialNumber)
	assert.Equal(t, entities.CAStatusRevoked, revoked[0].Status)
	assert.NotNil(t, revoked[0].RevokedAt)

	// The tenant may ask for one again, with a key of its own.
	again, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "Again", KeyAlgorithm: "ECDSA-P384", ValidityYears: 1})
	require.NoError(t, err)
	assert.NotEqual(t, made.ID, again.ID)
	assert.Equal(t, "ECDSA-P-384", again.KeyAlgorithm)
}

func TestInspectionCA_InputRefused(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	for name, req := range map[string]CreateInspectionCARequest{
		"no common name":    {},
		"negative validity": {CommonName: "x", ValidityYears: -1},
		"unknown algorithm": {CommonName: "x", KeyAlgorithm: "ECDSA-P999"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, req)
			require.Error(t, err)
			_, err = svc.GetInspectionCA(ctx, inspectedTenant)
			require.ErrorIs(t, err, ErrInspectionCANotFound, "a refused request must leave no reservation")
		})
	}
	_, err := svc.CreateInspectionCA(ctx, "", CreateInspectionCARequest{CommonName: "x"})
	require.Error(t, err)
	_, err = svc.GetInspectionCA(ctx, "")
	require.Error(t, err)
	require.Error(t, svc.DestroyInspectionCA(ctx, ""))

	// With no crypto policy check to pass, none is made.
	svc.SetIssuerSignaturePolicy(nil)
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, ErrIssuerPolicyNotConfigured)
	_, err = svc.GetInspectionCA(ctx, inspectedTenant)
	require.ErrorIs(t, err, ErrInspectionCANotFound)
	assert.Zero(t, f.keyCount(t))

	svc.SetTenantCAKeys(nil)
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, ErrTenantCAKeysNotConfigured)
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), ErrTenantCAKeysNotConfigured)
}

// The software backend exports keys: it is refused, and nothing is left.
func TestInspectionCA_ExportableBackendRefused(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	svc.SetTenantCAKeys(newSoftwareTenantCAKeys(t))
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, kms.ErrKeyExportable)
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
}

// A caller of one tenant reaches no other tenant's authority.
func TestInspectionCA_OtherTenantRefused(t *testing.T) {
	f := newInspectionFixture(t)
	svc := f.replica(t)
	own := callerCtx(boundTenantA)
	made, err := svc.CreateInspectionCA(own, boundTenantA, CreateInspectionCARequest{CommonName: "A"})
	require.NoError(t, err)

	foreign := callerCtx(boundTenantB)
	var refused *TenantBindingError
	_, err = svc.CreateInspectionCA(foreign, boundTenantA, CreateInspectionCARequest{CommonName: "B"})
	require.ErrorAs(t, err, &refused)
	_, err = svc.GetInspectionCA(foreign, boundTenantA)
	require.ErrorAs(t, err, &refused)
	require.ErrorAs(t, svc.DestroyInspectionCA(foreign, boundTenantA), &refused)

	read, err := svc.GetInspectionCA(own, boundTenantA)
	require.NoError(t, err)
	assert.Equal(t, made.ID, read.ID)
	assert.Equal(t, entities.CAStatusActive, read.Status)
}

// The authority is no CA of the tenant's identity: it is in no CA listing and
// never becomes the tenant's signing CA.
func TestInspectionCA_SeparateFromIdentity(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	_, err := svc.CreateTenantRootCA(ctx, inspectedTenant, CreateTenantRootCARequest{CommonName: "Identity Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "Inspection"})
	require.NoError(t, err)

	restarted := f.replica(t)
	_, signing, err := restarted.GetTenantSigningCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, "Identity Root", signing.Subject.CommonName)
	require.Error(t, parseInspectionCert(t, made).CheckSignatureFrom(signing), "the authority must not chain to the identity root")
	record := tenantRecord(t, svc, inspectedTenant)
	assert.Empty(t, record.IntermediateCAs)
	assert.Equal(t, "Identity Root", record.RootCA.CommonName)

	require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
	_, _, err = restarted.GetTenantSigningCA(ctx, inspectedTenant)
	require.NoError(t, err, "destroying the authority must leave the identity CA")
}

// faultyKeys fails the operations its fields name.
type faultyKeys struct {
	kms.TenantCAKeys
	storeErr, deleteErr error
	beforeStore         func()
}

func (k *faultyKeys) StoreCACertificate(ctx context.Context, tenantID, caID string, cert *x509.Certificate) error {
	if k.beforeStore != nil {
		k.beforeStore()
	}
	if k.storeErr != nil {
		return k.storeErr
	}
	return k.TenantCAKeys.StoreCACertificate(ctx, tenantID, caID, cert)
}

func (k *faultyKeys) DeleteCA(ctx context.Context, tenantID, caID string) error {
	if k.deleteErr != nil {
		return k.deleteErr
	}
	return k.TenantCAKeys.DeleteCA(ctx, tenantID, caID)
}

var errDeleteDown = errors.New("key deletion down")

func TestInspectionCA_FailedCreationLeavesNothing(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	keys := &faultyKeys{TenantCAKeys: f.keys, storeErr: errCertStoreDown}
	svc.SetTenantCAKeys(keys)

	// The request is cancelled too: the clean-up still runs.
	cancelled, cancel := context.WithCancel(ctx)
	keys.beforeStore = cancel
	_, err := svc.CreateInspectionCA(cancelled, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errCertStoreDown)
	assert.Zero(t, f.keyCount(t))
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)

	// A key that cannot be deleted stays named, and a destroy removes it.
	keys.beforeStore, keys.deleteErr = nil, errDeleteDown
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errCertStoreDown)
	require.ErrorIs(t, err, errDeleteDown)
	left, err := svc.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, entities.CAStatusCreating, left.Status)
	keys.storeErr, keys.deleteErr = nil, nil
	require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
	assert.Empty(t, tenantRecord(t, svc, inspectedTenant).RevokedInspectionCAs, "it never had a certificate")
}

// An issuer signature the crypto policies refuse makes no authority.
func TestInspectionCA_CryptoPolicyRefused(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	errPolicy := errors.New("not allowed")
	svc.SetIssuerSignaturePolicy(func(_ context.Context, tenant string, issuer *x509.Certificate) error {
		assert.Equal(t, inspectedTenant, tenant)
		assert.Equal(t, x509.ECDSA, issuer.PublicKeyAlgorithm)
		return errPolicy
	})
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errPolicy)
	assert.Zero(t, f.keyCount(t))
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
}

// A destroy whose key deletion failed leaves the authority revoked, never
// active again, and is finished by repeating it.
func TestInspectionCA_DestroyRetried(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	keys := &faultyKeys{TenantCAKeys: f.keys}
	svc.SetTenantCAKeys(keys)
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)

	keys.deleteErr = errDeleteDown
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), errDeleteDown)
	left, err := svc.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, entities.CAStatusRevoked, left.Status)
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "y"})
	require.ErrorIs(t, err, ErrInspectionCAExists)

	keys.deleteErr = nil
	require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
	assert.Len(t, tenantRecord(t, svc, inspectedTenant).RevokedInspectionCAs, 1)
}

// An authority another replica destroys while it is being made never becomes
// active, and its key is deleted.
func TestInspectionCA_DestroyedWhileCreating(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc, other := f.replica(t), f.replica(t)
	svc.SetTenantCAKeys(&faultyKeys{TenantCAKeys: f.keys, beforeStore: func() {
		assert.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant))
	}})
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, ErrInspectionCAInterrupted)
	_, err = svc.GetInspectionCA(ctx, inspectedTenant)
	require.ErrorIs(t, err, ErrInspectionCANotFound)
	assert.Zero(t, f.keyCount(t))
}

// Replicas asked at once make one authority and one key.
func TestInspectionCA_ConcurrentCreatesMakeOne(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	const replicas = 6
	errs := make([]error, replicas)
	var wg sync.WaitGroup
	for i := range replicas {
		svc := f.replica(t)
		wg.Go(func() {
			_, errs[i] = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
		})
	}
	wg.Wait()
	made := 0
	for _, err := range errs {
		if err == nil {
			made++
			continue
		}
		require.ErrorIs(t, err, ErrInspectionCAExists)
	}
	assert.Equal(t, 1, made)
	assert.Equal(t, 1, f.keyCount(t))
}

// A deleted tenant's inventory names the authority, so its key goes too.
func TestInspectionCA_InTenantKeyInventory(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)
	inventory := svc.tenantCAKeyInventory(ctx, inspectedTenant)
	assert.Contains(t, inventory, made.ID)
	svc.releaseTenantCAKeys(ctx, inspectedTenant, inventory)
	assert.Zero(t, f.keyCount(t))
}

func TestUnexpiredInspectionCAs(t *testing.T) {
	now := time.Now()
	live := &entities.TenantInspectionCA{ID: "live", NotAfter: now.Add(time.Hour)}
	expired := &entities.TenantInspectionCA{ID: "expired", NotAfter: now.Add(-time.Hour)}
	assert.Equal(t, []*entities.TenantInspectionCA{live}, unexpiredInspectionCAs([]*entities.TenantInspectionCA{expired, nil, live}, now))
}
