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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	db "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/internal/keyslot"
	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/internal/leaselock/leaselocktest"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/phone"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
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
	return &inspectionFixture{tenantCARestartFixture: f, base: base, keys: keysOver(namedBackend{base, ""})}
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
	stored, err := f.base.ListCerts(ctx)
	require.NoError(t, err)
	assert.Empty(t, stored, "the certificate stands in the tenant's record alone")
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
	record, err := svc.TenantRecord(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Nil(t, record, "a refusal must write no record")

	_, err = svc.caInventoryRecord(ctx, inspectedTenant)
	require.NoError(t, err)
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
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
	*backendkms.Service
	// createErr is returned once the key is made, so the key is left.
	createErr, deleteErr error
	// deletedErr is returned once the key is deleted, so it is gone.
	deletedErr error
	// beforeCreate runs right before the key is made, afterCreate right after.
	beforeCreate, afterCreate func()
	signs                     atomic.Int32
	// notMade are the algorithms the device behind the backend refuses.
	notMade []string
	// beforeDelete runs with the context an authority's key is deleted under.
	beforeDelete func(context.Context)
	// deletes counts the deletions of an authority's key, deletesCA those
	// of any other CA of the tenant.
	deletes, deletesCA atomic.Int32
	// deferred makes the backend one whose deletions are not final.
	deferred bool
}

func (k *faultyKeys) NonExportableBackend(ctx context.Context, tenantID, algorithm string) (string, string, error) {
	backend, full, err := k.Service.NonExportableBackend(ctx, tenantID, algorithm)
	if err == nil && k.deferred {
		return "", "", kms.ErrKeyDeletionDeferred
	}
	return backend, full, err
}

func (k *faultyKeys) CreateNonExportableCAKey(ctx context.Context, tenantID, caID, backend, algorithm string, ended func(context.Context) error) (crypto.Signer, error) {
	if k.beforeCreate != nil {
		k.beforeCreate()
	}
	if slices.Contains(k.notMade, algorithm) {
		return nil, fmt.Errorf("%w: the device makes no %s key", kms.ErrInvalidInput, algorithm)
	}
	signer, err := k.Service.CreateNonExportableCAKey(ctx, tenantID, caID, backend, algorithm, ended)
	if err != nil {
		return nil, err
	}
	if k.afterCreate != nil {
		k.afterCreate()
	}
	if k.createErr != nil {
		return nil, k.createErr
	}
	return countedSigner{signer, &k.signs}, nil
}

func (k *faultyKeys) DeleteNonExportableCAKey(ctx context.Context, tenantID, caID, backend, algorithm, providerKeyID string) error {
	k.deletes.Add(1)
	if k.beforeDelete != nil {
		k.beforeDelete(ctx)
	}
	if k.deleteErr != nil {
		return k.deleteErr
	}
	if err := k.Service.DeleteNonExportableCAKey(ctx, tenantID, caID, backend, algorithm, providerKeyID); err != nil {
		return err
	}
	if k.deferred {
		return kms.ErrKeyDeletionDeferred
	}
	return k.deletedErr
}

func (k *faultyKeys) DeleteCA(ctx context.Context, tenantID, caID string) error {
	k.deletesCA.Add(1)
	if k.deleteErr != nil {
		return k.deleteErr
	}
	return k.Service.DeleteCA(ctx, tenantID, caID)
}

// countedSigner counts the signatures its key makes.
type countedSigner struct {
	crypto.Signer
	signs *atomic.Int32
}

func (c countedSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.signs.Add(1)
	return c.Signer.Sign(random, digest, opts)
}

var errDeleteDown = errors.New("key deletion down")

func TestInspectionCA_FailedCreationLeavesNothing(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	keys := &faultyKeys{Service: f.keys, createErr: errCertStoreDown}
	svc.SetTenantCAKeys(keys)

	// The request is cancelled too: the clean-up still runs.
	cancelled, cancel := context.WithCancel(ctx)
	keys.afterCreate = cancel
	keys.beforeDelete = func(ctx context.Context) {
		assert.NoError(t, ctx.Err())
		_, bounded := ctx.Deadline()
		assert.True(t, bounded, "a clean-up of its own ends by itself")
	}
	_, err := svc.CreateInspectionCA(cancelled, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errCertStoreDown)
	assert.Zero(t, f.keyCount(t))
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)

	// A key that cannot be deleted stays named, and a destroy removes it.
	keys.afterCreate, keys.beforeDelete, keys.deleteErr = nil, nil, errDeleteDown
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errCertStoreDown)
	require.ErrorIs(t, err, errDeleteDown)
	left, err := svc.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, entities.CAStatusRevoked, left.Status)
	keys.createErr, keys.deleteErr = nil, nil
	require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
	assert.Empty(t, tenantRecord(t, svc, inspectedTenant).RevokedInspectionCAs, "it never had a certificate")
}

// An issuer signature the crypto policies refuse makes no authority.
func TestInspectionCA_CryptoPolicyRefused(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	keys := &faultyKeys{Service: f.keys}
	svc.SetTenantCAKeys(keys)
	errPolicy := errors.New("not allowed")
	svc.SetIssuerSignaturePolicy(func(_ context.Context, tenant string, issuer *x509.Certificate) error {
		assert.Equal(t, inspectedTenant, tenant)
		assert.Equal(t, x509.ECDSA, issuer.PublicKeyAlgorithm)
		assert.IsType(t, &ecdsa.PublicKey{}, issuer.PublicKey)
		assert.Equal(t, "x", issuer.Subject.CommonName)
		assert.Equal(t, issuer.Subject, issuer.Issuer)
		return errPolicy
	})
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errPolicy)
	assert.Zero(t, keys.signs.Load(), "a refused key must sign nothing")
	assert.Zero(t, f.keyCount(t))
	record, err := svc.TenantRecord(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Nil(t, record)

	svc.SetIssuerSignaturePolicy(func(context.Context, string, *x509.Certificate) error { return nil })
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)
	assert.Equal(t, int32(1), keys.signs.Load())
}

// policyPermit is the issuer signature check over the two policies, as
// XKMSService.PermitIssuerSignature makes it.
func policyPermit(operator, tenant *cryptoagility.Policy) IssuerSignaturePolicy {
	signatures := cryptoagility.NewSet(
		cryptoagility.Name(types.SigSHA256WithRSA), cryptoagility.Name(types.SigECDSAWithSHA256),
		cryptoagility.Name(types.SigECDSAWithSHA384), cryptoagility.Name(types.SigECDSAWithSHA512),
		cryptoagility.Name(types.SigEd25519))
	return func(_ context.Context, _ string, issuer *x509.Certificate) error {
		key, err := cryptoagility.KeyFromPublic(issuer.PublicKey)
		if err != nil {
			return err
		}
		allowed, err := cryptoagility.Allowed(cryptoagility.UseCertificateIssuerSignature, signatures, operator, tenant, key)
		if err != nil {
			return err
		}
		if len(allowed) == 0 {
			return &xkms.ErrValidation{Sentinel: cryptoagility.ErrNoAllowedAlgorithm}
		}
		return nil
	}
}

// issuerPolicy limits the issuer signature to the allowed names (none means
// every name) of at least minStrength bits.
func issuerPolicy(minStrength int, allowed ...types.SignatureAlgorithmName) *cryptoagility.Policy {
	use := cryptoagility.UsePolicy{Use: cryptoagility.UseCertificateIssuerSignature, MinStrength: minStrength}
	for _, name := range allowed {
		use.Allowed = append(use.Allowed, cryptoagility.Name(name))
	}
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{use}}
}

// limitedProvider is sealedProvider that declares only the given keys.
type limitedProvider struct {
	sealedProvider
	declared types.KeyAlgorithms
}

func (p limitedProvider) Capabilities() types.Capabilities {
	c := p.sealedProvider.Capabilities()
	c.KeyAlgorithms = p.declared
	return c
}

// A request that names no algorithm gets the default, ECDSA on P-256, or the
// strongest key the policies allow in its place.
func TestInspectionCA_UnnamedAlgorithm(t *testing.T) {
	for name, tc := range map[string]struct {
		operator, tenant *cryptoagility.Policy
		want             string
		curve            elliptic.Curve
	}{
		"no policy":                    {nil, nil, "ECDSA-P-256", elliptic.P256()},
		"tenant allows only P-384":     {nil, issuerPolicy(0, types.SigECDSAWithSHA384), "ECDSA-P-384", elliptic.P384()},
		"operator allows only P-384":   {issuerPolicy(0, types.SigECDSAWithSHA384), nil, "ECDSA-P-384", elliptic.P384()},
		"both allow only P-384":        {issuerPolicy(192), issuerPolicy(0, types.SigECDSAWithSHA256, types.SigECDSAWithSHA384), "ECDSA-P-384", elliptic.P384()},
		"operator asks for 192 bits":   {issuerPolicy(192), nil, "ECDSA-P-521", elliptic.P521()},
		"P-256 allowed among stronger": {nil, issuerPolicy(0, types.SigECDSAWithSHA256, types.SigECDSAWithSHA512), "ECDSA-P-256", elliptic.P256()},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := callerCtx(inspectedTenant)
			f := newInspectionFixture(t)
			svc := f.replica(t)
			svc.SetIssuerSignaturePolicy(policyPermit(tc.operator, tc.tenant))
			made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.NoError(t, err)
			assert.Equal(t, tc.want, made.KeyAlgorithm)
			pub, ok := parseInspectionCert(t, made).PublicKey.(*ecdsa.PublicKey)
			require.True(t, ok)
			assert.Equal(t, tc.curve, pub.Curve)
			assert.Equal(t, 1, f.keyCount(t))
			require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
			assert.Zero(t, f.keyCount(t))
		})
	}
}

// With nothing allowed the creation fails before it reserves or makes
// anything, and an algorithm the request names is refused, not replaced.
func TestInspectionCA_NoAllowedAlgorithm(t *testing.T) {
	for name, tc := range map[string]struct {
		operator, tenant *cryptoagility.Policy
		algorithm        string
		reserves         bool
	}{
		"nothing allowed": {issuerPolicy(0, types.SigECDSAWithSHA256), issuerPolicy(0, types.SigECDSAWithSHA384), "", false},
		"named, refused":  {nil, issuerPolicy(0, types.SigECDSAWithSHA384), "ECDSA-P256", true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := callerCtx(inspectedTenant)
			f := newInspectionFixture(t)
			svc := f.replica(t)
			var made atomic.Int32
			keys := &faultyKeys{Service: f.keys, beforeCreate: func() { made.Add(1) }}
			svc.SetTenantCAKeys(keys)
			svc.SetIssuerSignaturePolicy(policyPermit(tc.operator, tc.tenant))
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x", KeyAlgorithm: tc.algorithm})
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
			if !tc.reserves {
				assert.Zero(t, made.Load(), "no key may be asked for")
			}
			assert.Zero(t, keys.signs.Load())
			assert.Zero(t, f.keyCount(t))
			_, err = svc.GetInspectionCA(ctx, inspectedTenant)
			require.ErrorIs(t, err, ErrInspectionCANotFound)
		})
	}
}

// The choice is made among the keys the backend declares, and never takes a
// weaker key while a stronger one is allowed.
func TestChooseInspectionKey_Backend(t *testing.T) {
	rsaSizes := []int{2048, 3072, 4096}
	for name, tc := range map[string]struct {
		declared types.KeyAlgorithms
		tenant   *cryptoagility.Policy
		want     string
	}{
		"no P-256":                  {types.KeyAlgorithms{ECDSACurves: []string{"P-384"}, RSAKeySizes: rsaSizes}, nil, "ECDSA-P-384"},
		"no P-521":                  {types.KeyAlgorithms{ECDSACurves: []string{"P-256", "P-384"}}, issuerPolicy(192), "ECDSA-P-384"},
		"largest RSA":               {types.KeyAlgorithms{RSAKeySizes: rsaSizes}, nil, "RSA-4096"},
		"only RSA-2048":             {types.KeyAlgorithms{RSAKeySizes: []int{2048}}, nil, "RSA-2048"},
		"Ed25519 before RSA-2048":   {types.KeyAlgorithms{RSAKeySizes: []int{2048}, Ed25519: true}, nil, "Ed25519"},
		"RSA-2048 below the policy": {types.KeyAlgorithms{RSAKeySizes: []int{2048}}, issuerPolicy(128), ""},
		"declares none":             {types.KeyAlgorithms{}, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
			require.NoError(t, err)
			base, err := xkms.New(&xkms.BackendConfig{Backend: limitedProvider{sealedProvider{provider}, tc.declared}, CertStorage: storage.New()})
			require.NoError(t, err)
			_, algorithm, err := chooseInspectionKey(context.Background(), backendkms.NewForBackend(base), policyPermit(nil, tc.tenant), inspectedTenant, "x", nil)
			if tc.want == "" {
				require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, algorithm)
		})
	}
}

// A destroy whose key deletion failed leaves the authority revoked, never
// active again, and is finished by repeating it.
func TestInspectionCA_DestroyRetried(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	keys := &faultyKeys{Service: f.keys}
	svc.SetTenantCAKeys(keys)
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)

	keys.deleteErr = errDeleteDown
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), errDeleteDown)
	left, err := svc.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, entities.CAStatusRevoked, left.Status)
	assert.Empty(t, left.CertificatePEM, "only an active authority's certificate is given out")
	assert.NotEmpty(t, left.SerialNumber)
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
	svc.SetTenantCAKeys(&faultyKeys{Service: f.keys, afterCreate: func() {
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
	inventory, err := svc.tenantCAKeyInventory(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Contains(t, inventory, made.ID)
	svc.releaseTenantCAKeys(ctx, inspectedTenant, inventory)
	assert.Zero(t, f.keyCount(t))
}

// namedBackend is a key backend with the name it is configured under and the
// server it is on, as the server hands it out.
type namedBackend struct {
	xkms.Backend
	name string
}

func (b namedBackend) NamedKeyBackend() (string, xkms.Backend) { return b.name, b.Backend }
func (namedBackend) KeyOwner() string                          { return "here" }

func keysOver(b xkms.Backend) *backendkms.Service {
	return backendkms.New(func() (xkms.Backend, error) { return b, nil })
}

// The record names the backend that holds the key: with another backend at
// hand a destroy is refused and the record stays.
func TestInspectionCA_BackendChanged(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f, elsewhere := newInspectionFixture(t), newInspectionFixture(t)
	svc := f.replica(t)
	atHand := namedBackend{f.base, "first"}
	svc.SetTenantCAKeys(backendkms.New(func() (xkms.Backend, error) { return atHand, nil }))
	made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)

	atHand = namedBackend{elsewhere.base, "second"}
	for range 2 {
		require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), kms.ErrKeyBackendChanged)
		require.ErrorIs(t, svc.DeleteTenantRecord(ctx, inspectedTenant), kms.ErrKeyBackendChanged)
		left, err := svc.GetInspectionCA(ctx, inspectedTenant)
		require.NoError(t, err)
		assert.Equal(t, made.ID, left.ID)
		assert.Equal(t, 1, f.keyCount(t))
	}

	atHand = namedBackend{f.base, "first"}
	require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
	_, err = svc.GetInspectionCA(ctx, inspectedTenant)
	require.ErrorIs(t, err, ErrInspectionCANotFound)
}

// expireCreation moves the authority's creation so far back that its creator
// should be done.
func expireCreation(t *testing.T, svc *TenantAwareAdminService, tenantID string) {
	t.Helper()
	past := time.Now().Add(-time.Second)
	_, err := svc.updateTenantRecord(context.Background(), tenantID, nil, func(tenant *entities.Tenant) error {
		tenant.InspectionCA.CreatingUntil = &past
		return nil
	})
	require.NoError(t, err)
}

// A destroy that comes before the key is made leaves the authority in the
// record, so the key a creator then makes and never cleans up is named, and a
// repeated destroy removes it.
func TestInspectionCA_DestroyedBeforeKeyMade(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc, other := f.replica(t), f.replica(t)
	svc.SetTenantCAKeys(&faultyKeys{
		Service: f.keys,
		beforeCreate: func() {
			assert.ErrorIs(t, other.DestroyInspectionCA(ctx, inspectedTenant), ErrInspectionCAStillCreating)
			// That the creator is late does not say it stopped.
			expireCreation(t, other, inspectedTenant)
			assert.ErrorIs(t, other.DestroyInspectionCA(ctx, inspectedTenant), ErrInspectionCAStillCreating)
			assert.ErrorIs(t, other.DeleteTenantRecord(ctx, inspectedTenant), ErrInspectionCAStillCreating)
			assert.Zero(t, f.keyCount(t))
		},
		// The creator stops here: no code of its own runs any more.
		afterCreate: runtime.Goexit,
	})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_, _ = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	}()
	<-stopped
	require.Equal(t, 1, f.keyCount(t), "the creator made the key after the destroy")

	left, err := other.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, entities.CAStatusRevoked, left.Status)
	_, err = f.keys.CASigner(ctx, inspectedTenant, left.ID)
	require.NoError(t, err, "the record names the key")

	require.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant), "the one key of the reservation is found and deleted")
	assert.Zero(t, f.keyCount(t))
	_, err = other.GetInspectionCA(ctx, inspectedTenant)
	require.ErrorIs(t, err, ErrInspectionCANotFound)
}

// A creator whose reservation is gone makes no key, and one that cannot
// delete the key it made names it in the record again.
func TestInspectionCA_CreatorFindsReservationGone(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc, other := f.replica(t), f.replica(t)
	require.ErrorIs(t, svc.checkInspectionReservation(ctx, inspectedTenant, "inspection-x"), ErrInspectionCAInterrupted)

	keys := &faultyKeys{Service: f.keys, deleteErr: errDeleteDown}
	var reserved entities.TenantInspectionCA
	keys.afterCreate = func() {
		reserved = *tenantRecord(t, svc, inspectedTenant).InspectionCA
		assert.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant))
		// The backend makes the key once more, after the entry is gone.
		_, err := f.keys.CreateNonExportableCAKey(ctx, inspectedTenant, reserved.ID, reserved.KeyBackend, reserved.KeyAlgorithm, nil)
		assert.NoError(t, err)
	}
	svc.SetTenantCAKeys(keys)
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, ErrInspectionCAInterrupted)
	require.ErrorIs(t, err, errDeleteDown)
	left, err := svc.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, entities.CAStatusRevoked, left.Status)
	assert.Equal(t, reserved.ID, left.ID)
	_, err = f.keys.CASigner(ctx, inspectedTenant, left.ID)
	require.NoError(t, err, "the restored record names the key that is left")
	require.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant), "one destroy finishes: the creator is done")
	_, err = svc.GetInspectionCA(ctx, inspectedTenant)
	require.ErrorIs(t, err, ErrInspectionCANotFound)
	assert.Zero(t, f.keyCount(t))
}

// mainKeys is a key service written before inspection authorities: it has
// the methods of kms.TenantCAKeys and no other. They are spelled out, so that
// a method added to that interface breaks this file.
type mainKeys struct{ svc *backendkms.Service }

func (k mainKeys) CreateCAKey(ctx context.Context, tenantID, caID string, algorithm x509.PublicKeyAlgorithm) (crypto.Signer, error) {
	return k.svc.CreateCAKey(ctx, tenantID, caID, algorithm)
}

func (k mainKeys) CASigner(ctx context.Context, tenantID, caID string) (crypto.Signer, error) {
	return k.svc.CASigner(ctx, tenantID, caID)
}

func (k mainKeys) StoreCACertificate(ctx context.Context, tenantID, caID string, cert *x509.Certificate) error {
	return k.svc.StoreCACertificate(ctx, tenantID, caID, cert)
}

func (k mainKeys) CACertificate(ctx context.Context, tenantID, caID string) (*x509.Certificate, error) {
	return k.svc.CACertificate(ctx, tenantID, caID)
}

func (k mainKeys) DeleteCA(ctx context.Context, tenantID, caID string) error {
	return k.svc.DeleteCA(ctx, tenantID, caID)
}

// A key service written before still is a tenant CA key service, by the type
// assertion the ACME client and the ACME handlers make, and is refused for an
// inspection authority before anything is reserved.
func TestInspectionCA_KeyServiceWithoutInspectionKeys(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	var service any = mainKeys{f.keys}
	keys, ok := service.(kms.TenantCAKeys)
	require.True(t, ok)
	svc.SetTenantCAKeys(keys)
	_, err := svc.caInventoryRecord(ctx, inspectedTenant)
	require.NoError(t, err)

	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, ErrTenantCAKeysNotConfigured)
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
	assert.Zero(t, f.keyCount(t))
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), ErrTenantCAKeysNotConfigured)
}

// A backend with one fixed key slot is refused before the reservation.
func TestInspectionCA_FixedSlotRefused(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	t.Cleanup(keyslot.Register(func(p any) (fixed, known bool) {
		is := p == any(f.base.KeyProvider())
		return is, is
	}))
	svc := f.replica(t)
	_, err := svc.caInventoryRecord(ctx, inspectedTenant)
	require.NoError(t, err)
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, backendkms.ErrFixedSlot)
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
}

// A record under the hash of the asked ID that names another tenant is
// refused, unchanged and without a word about that tenant.
func TestInspectionCA_OtherTenantsRecordRefused(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	const holder = "holder-of-the-record"
	record := newTenantEntity(holder, "Holder", nil)
	record.SetEntityID(entities.StringToEntityID(inspectedTenant))
	reservation := &entities.TenantInspectionCA{ID: "inspection-held", Status: entities.CAStatusCreating}

	for name, authority := range map[string]*entities.TenantInspectionCA{"none": nil, "one": reservation} {
		t.Run(name, func(t *testing.T) {
			record.InspectionCA = authority
			require.NoError(t, svc.tenantDAO.Save(ctx, record))
			refused := func(err error) {
				t.Helper()
				require.ErrorIs(t, err, ErrInvalidTenantID)
				assert.NotContains(t, err.Error(), holder)
				assert.NotContains(t, err.Error(), "Holder")
			}
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			refused(err)
			_, err = svc.GetInspectionCA(ctx, inspectedTenant)
			refused(err)
			refused(svc.DestroyInspectionCA(ctx, inspectedTenant))
			refused(svc.DeleteTenantRecord(ctx, inspectedTenant))
			refused(svc.CreateTenantRecord(ctx, inspectedTenant, "New", nil))
			// The activation checks the record it changes.
			refused(reservedInspectionCA(record, inspectedTenant, "inspection-held"))

			kept := tenantRecord(t, svc, inspectedTenant)
			assert.Equal(t, holder, kept.ID)
			assert.Equal(t, authority, kept.InspectionCA)
		})
	}
	assert.Zero(t, f.keyCount(t))
}

// hookedTenants is a tenant service that runs a hook before a deletion
// commits, and one between the answer of a read and its return.
type hookedTenants struct {
	*fakeTenantServicer
	beforeDelete func()
	// deleteErr fails a deletion, which then does not commit.
	deleteErr error
	afterGet  func()
	// getErr fails every read, and afterCreate runs once a tenant is made.
	getErr      error
	afterCreate func()
}

func (h *hookedTenants) GetTenant(ctx context.Context, tenantID string) (*qrdbsdk.ServiceTenantInfo, error) {
	if h.getErr != nil {
		return nil, h.getErr
	}
	info, err := h.fakeTenantServicer.GetTenant(ctx, tenantID)
	if h.afterGet != nil {
		h.afterGet()
	}
	return info, err
}

func (h *hookedTenants) CreateTenant(ctx context.Context, id, name string, isolation qrdbsdk.TenantIsolationType, opts ...qrdbsdk.CreateTenantOption) (*qrdbsdk.ServiceTenantInfo, error) {
	info, err := h.fakeTenantServicer.CreateTenant(ctx, id, name, isolation, opts...)
	if err == nil && h.afterCreate != nil {
		h.afterCreate()
	}
	return info, err
}

func (h *hookedTenants) DeleteTenant(ctx context.Context, tenantID string) error {
	if h.beforeDelete != nil {
		h.beforeDelete()
	}
	if h.deleteErr != nil {
		return h.deleteErr
	}
	return h.fakeTenantServicer.DeleteTenant(ctx, tenantID)
}

// unlockedTenants serves a replica whose lifecycle lock always succeeds, so a
// test can order two calls itself.
type unlockedTenants struct{ *hookedTenants }

type noTenantLock struct{}

func (noTenantLock) Confirm(context.Context) error { return nil }
func (noTenantLock) Lost() <-chan struct{}         { return nil }
func (noTenantLock) Unlock(context.Context) error  { return nil }

func (unlockedTenants) LockTenantLifecycle(context.Context, string) (xkms.TenantLifecycleLock, error) {
	return noTenantLock{}, nil
}

// leasedTenants serves one replica of several that share a lease service.
type leasedTenants struct {
	*hookedTenants
	locks *leaselock.Locker
}

func (l leasedTenants) LockTenantLifecycle(ctx context.Context, tenantID string) (xkms.TenantLifecycleLock, error) {
	return l.locks.Lock(ctx, tenantID)
}

// deletionFixture is a live tenant and a replica that serves it.
func (f *inspectionFixture) liveTenant(t *testing.T) (*TenantAwareAdminService, *hookedTenants) {
	t.Helper()
	svc, tenants := f.replica(t), &hookedTenants{fakeTenantServicer: newFakeTenantServicer()}
	svc.SetTenantService(tenants)
	createInspectedTenant(t, svc)
	return svc, tenants
}

func inspectedTenantRequest() CreateTenantRequest {
	return CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: inspectedTenant, Name: "Inspected"}
}

func createInspectedTenant(t *testing.T, svc *TenantAwareAdminService) {
	t.Helper()
	_, err := svc.CreateTenant(platformCtx(), inspectedTenantRequest())
	require.NoError(t, err)
}

// tenantDeleters are the two callers that delete a tenant and its record.
var tenantDeleters = map[string]func(*TenantAwareAdminService, qrdbsdk.ServiceTenantServicer) func(context.Context, string) error{
	"admin": func(svc *TenantAwareAdminService, _ qrdbsdk.ServiceTenantServicer) func(context.Context, string) error {
		return svc.DeleteTenant
	},
	"core": func(svc *TenantAwareAdminService, tenants qrdbsdk.ServiceTenantServicer) func(context.Context, string) error {
		core := &xkms.XKMSService{}
		core.SetTenantRecords(svc)
		core.SetTenantService(tenants)
		return core.DeleteTenant
	},
}

// A tenant's record stays while it names a key that was not deleted, the
// caller is told, no tenant takes its place, and a repeated deletion finishes.
func TestDeleteTenant_InspectionKeyNotDeleted(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			keys := &faultyKeys{Service: f.keys}
			svc.SetTenantCAKeys(keys)
			made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.NoError(t, err)

			keys.deleteErr = errDeleteDown
			deleteTenant := deleter(svc, tenants)
			for range 2 {
				require.ErrorIs(t, deleteTenant(ctx, inspectedTenant), errDeleteDown)
				assert.Equal(t, made.ID, tenantRecord(t, svc, inspectedTenant).InspectionCA.ID)
			}
			_, err = svc.CreateTenant(ctx, inspectedTenantRequest())
			require.ErrorIs(t, err, errDeleteDown)
			require.ErrorIs(t, svc.PrepareTenantCreation(ctx, inspectedTenant), errDeleteDown)
			require.ErrorIs(t, svc.CreateTenantRecord(ctx, inspectedTenant, "Again", nil), ErrInspectionCAExists)
			require.Error(t, svc.saveTenantEntity(ctx, newTenantEntity(inspectedTenant, "Again", nil)))
			assert.Equal(t, made.ID, tenantRecord(t, svc, inspectedTenant).InspectionCA.ID)
			assert.Equal(t, 1, f.keyCount(t))

			keys.deleteErr = nil
			require.NoError(t, deleteTenant(ctx, inspectedTenant))
			assert.Zero(t, f.keyCount(t))
			record, err := svc.TenantRecord(ctx, inspectedTenant)
			require.NoError(t, err)
			assert.Nil(t, record)
			require.Error(t, deleteTenant(ctx, inspectedTenant), "nothing is left to delete")
		})
	}
}

// A tenant made again gets a record of its own once the key an earlier one
// left is gone, and a late step of the earlier deletion takes nothing of it.
func TestDeleteTenant_MadeAgainKeepsItsAuthority(t *testing.T) {
	ctx := platformCtx()
	f := newInspectionFixture(t)
	svc, tenants := f.liveTenant(t)
	keys := &faultyKeys{Service: f.keys}
	svc.SetTenantCAKeys(keys)
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "first"})
	require.NoError(t, err)
	release := svc.PrepareTenantRelease(ctx, inspectedTenant)
	keys.deleteErr = errDeleteDown
	require.ErrorIs(t, svc.DeleteTenant(ctx, inspectedTenant), errDeleteDown)

	keys.deleteErr = nil
	createInspectedTenant(t, svc)
	assert.Zero(t, f.keyCount(t), "the earlier tenant's key goes before the new tenant is made")
	made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "second"})
	require.NoError(t, err)
	assert.Contains(t, tenants.tenants, inspectedTenant)

	release(ctx)
	require.NoError(t, svc.DeleteTenantRecord(ctx, inspectedTenant))
	read, err := svc.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, made.ID, read.ID)
	assert.Equal(t, entities.CAStatusActive, read.Status)
	assert.Equal(t, 1, f.keyCount(t))
}

// No authority is reserved once the tenant's deletion has begun.
func TestDeleteTenant_CreationAfterItBegan(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			other := f.replica(t)
			other.SetTenantService(tenants)
			tenants.beforeDelete = func() {
				_, err := other.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
				assert.ErrorIs(t, err, ErrTenantDeleted)
				assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
			}
			require.NoError(t, deleter(svc, tenants)(ctx, inspectedTenant))
			_, err := other.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.ErrorIs(t, err, ErrTenantNotFound)
			assert.Zero(t, f.keyCount(t))
		})
	}
}

// A tenant deleted while its authority is being made keeps its record until
// the creator is done; the creator leaves no key, and a repeated deletion
// finishes.
func TestDeleteTenant_DuringCreation(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			other := f.replica(t)
			other.SetTenantService(tenants)
			deleteTenant := deleter(other, tenants)
			svc.SetTenantCAKeys(&faultyKeys{Service: f.keys, beforeCreate: func() {
				assert.ErrorIs(t, deleteTenant(ctx, inspectedTenant), ErrInspectionCAStillCreating)
				assert.NotNil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
			}})
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.ErrorIs(t, err, ErrTenantNotFound)
			assert.Zero(t, f.keyCount(t))

			require.NoError(t, deleteTenant(ctx, inspectedTenant))
			record, err := svc.TenantRecord(ctx, inspectedTenant)
			require.NoError(t, err)
			assert.Nil(t, record)
		})
	}
}

// unreadableTenantDAO is a record store that cannot be read.
type unreadableTenantDAO struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
}

var errRecordUnreadable = errors.New("tenant record cannot be read")

func (unreadableTenantDAO) Get(context.Context, uint64) (*entities.Tenant, error) {
	return nil, errRecordUnreadable
}

// A record that cannot be read may name a key: the deletion says so.
func TestDeleteTenant_RecordUnreadable(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.NoError(t, err)
			dao := svc.tenantDAO
			svc.tenantDAO = unreadableTenantDAO{dao}
			deleteTenant := deleter(svc, tenants)
			for range 2 {
				require.ErrorIs(t, deleteTenant(ctx, inspectedTenant), errRecordUnreadable)
			}
			svc.tenantDAO = dao
			assert.NotNil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
			assert.Equal(t, 1, f.keyCount(t))
			require.NoError(t, deleteTenant(ctx, inspectedTenant))
			assert.Zero(t, f.keyCount(t))
		})
	}
}

// oldRecord takes from the record what records written before key backends
// were do not have.
func oldRecord(t *testing.T, svc *TenantAwareAdminService, tenantID string) {
	t.Helper()
	_, err := svc.updateTenantRecord(context.Background(), tenantID, nil, func(tenant *entities.Tenant) error {
		tenant.InspectionCA.KeyBackend, tenant.InspectionCA.KeyAlgorithm = "", ""
		return nil
	})
	require.NoError(t, err)
}

// A record that names no key backend is bound to the one at hand when that
// holds the certificate's key, and to no other.
func TestInspectionCA_RecordWithoutKeyBackend(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f, elsewhere := newInspectionFixture(t), newInspectionFixture(t)
	svc := f.replica(t)
	atHand := namedBackend{f.base, "first"}
	keys := &faultyKeys{Service: backendkms.New(func() (xkms.Backend, error) { return atHand, nil })}
	svc.SetTenantCAKeys(keys)
	made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x", KeyAlgorithm: "ECDSA-P384"})
	require.NoError(t, err)
	cert := parseInspectionCert(t, made)
	require.NoError(t, f.keys.StoreCACertificate(ctx, inspectedTenant, made.ID, cert))
	oldRecord(t, svc, inspectedTenant)

	refused := func(why string) {
		t.Helper()
		require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), kms.ErrKeyBackendChanged, why)
		left := tenantRecord(t, svc, inspectedTenant).InspectionCA
		require.NotNil(t, left, why)
		assert.Empty(t, left.KeyBackend, why)
		assert.Equal(t, 1, f.keyCount(t), why)
	}
	atHand = namedBackend{elsewhere.base, "second"}
	refused("the backend at hand has no such key")
	_, err = keys.Service.CreateNonExportableCAKey(ctx, inspectedTenant, made.ID, "software:second@here", "ECDSA-P-384", nil)
	require.NoError(t, err)
	refused("the backend at hand has another key under the name")
	assert.Equal(t, 1, elsewhere.keyCount(t))

	// A deletion that fails after the binding is repeated under it.
	atHand = namedBackend{f.base, "first"}
	keys.deleteErr = errDeleteDown
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), errDeleteDown)
	bound := tenantRecord(t, svc, inspectedTenant).InspectionCA
	assert.Equal(t, "software:first@here", bound.KeyBackend)
	assert.Equal(t, "ECDSA-P-384", bound.KeyAlgorithm)
	keys.deleteErr = nil
	require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
	stored, err := f.base.ListCerts(ctx)
	require.NoError(t, err)
	assert.Empty(t, stored, "the certificate stored beside the key goes with it")
}

// Without a certificate nothing says which key is the authority's.
func TestInspectionCA_RecordWithoutKeyBackendOrCertificate(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)
	oldRecord(t, svc, inspectedTenant)
	_, err = svc.updateTenantRecord(ctx, inspectedTenant, nil, func(tenant *entities.Tenant) error {
		tenant.InspectionCA.CertificatePEM = ""
		return nil
	})
	require.NoError(t, err)
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), kms.ErrKeyBackendChanged)
	assert.Equal(t, 1, f.keyCount(t))
}

// A device may refuse an algorithm its backend declares: the next one allowed
// takes its place under the same reservation, unless the request named it.
func TestInspectionCA_DeviceRefusesAlgorithm(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	reservations := make(map[string]string)
	keys := &faultyKeys{Service: f.keys, notMade: []string{"ECDSA-P-256", "ECDSA-P-521"}}
	keys.beforeCreate = func() {
		reserved := tenantRecord(t, svc, inspectedTenant).InspectionCA
		reservations[reserved.KeyAlgorithm] = reserved.ID
	}
	svc.SetTenantCAKeys(keys)

	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x", KeyAlgorithm: "ECDSA-P256"})
	require.ErrorContains(t, err, "the device makes no ECDSA-P-256 key")
	assert.Len(t, reservations, 1, "a named algorithm is not replaced")
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)

	clear(reservations)
	made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)
	assert.Equal(t, "ECDSA-P-384", made.KeyAlgorithm)
	assert.Equal(t, "ECDSA-P-384", tenantRecord(t, svc, inspectedTenant).InspectionCA.KeyAlgorithm)
	assert.Equal(t, map[string]string{"ECDSA-P-256": made.ID, "ECDSA-P-521": made.ID, "ECDSA-P-384": made.ID}, reservations)
	require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))

	// With none left the request fails and nothing stays behind.
	keys.notMade = append(keys.notMade, "ECDSA-P-384", "Ed25519", "RSA-4096", "RSA-3072", "RSA-2048")
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.Error(t, err)
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
}

// unwritableTenantDAO is a record store that takes no change to a record.
type unwritableTenantDAO struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
}

var errRecordUnwritable = errors.New("tenant record cannot be written")

func (unwritableTenantDAO) CompareAndSwap(context.Context, *entities.Tenant, *entities.Tenant) (bool, error) {
	return false, errRecordUnwritable
}

// idRefusingDAO refuses to write a record that names the provider's key.
type idRefusingDAO struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
	err error
}

func (d *idRefusingDAO) CompareAndSwap(ctx context.Context, expected, next *entities.Tenant) (bool, error) {
	if next.InspectionCA != nil && next.InspectionCA.ProviderKeyID != "" {
		return false, d.err
	}
	return d.GenericDAO.CompareAndSwap(ctx, expected, next)
}

func (unwritableTenantDAO) SaveIfAbsent(context.Context, *entities.Tenant) (bool, error) {
	return false, errRecordUnwritable
}

// A creator that cannot record its end leaves the key it made: any replica
// finds it, and with it that the creation has ended.
func TestInspectionCA_EndOfCreationNotRecorded(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc, other := f.replica(t), f.replica(t)
	dao := svc.tenantDAO
	svc.SetTenantCAKeys(&faultyKeys{Service: f.keys, afterCreate: func() { svc.tenantDAO = unwritableTenantDAO{dao} }})
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errRecordUnwritable)
	assert.Equal(t, 1, f.keyCount(t))

	require.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
	assert.Nil(t, tenantRecord(t, other, inspectedTenant).InspectionCA)
}

// interruptedKeys delete the key, and their caller writes nothing after that.
type interruptedKeys struct {
	*backendkms.Service
	createErr error
	deleted   func()
}

func (k *interruptedKeys) CreateNonExportableCAKey(ctx context.Context, tenantID, caID, backend, algorithm string, ended func(context.Context) error) (crypto.Signer, error) {
	if _, err := k.Service.CreateNonExportableCAKey(ctx, tenantID, caID, backend, algorithm, ended); err != nil {
		return nil, err
	}
	return nil, k.createErr
}

func (k *interruptedKeys) DeleteNonExportableCAKey(ctx context.Context, tenantID, caID, backend, algorithm, providerKeyID string) error {
	defer k.deleted()
	return k.Service.DeleteNonExportableCAKey(ctx, tenantID, caID, backend, algorithm, providerKeyID)
}

// A creator that stops between the deletion of its key and the removal of the
// entry has noted its end before: a service started afterwards, which finds no
// key and never knew the creator, removes the entry.
func TestInspectionCA_CreatorStoppedAfterKeyDeleted(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	dao := svc.tenantDAO
	svc.SetTenantCAKeys(&interruptedKeys{Service: f.keys, createErr: errCertStoreDown, deleted: func() {
		svc.tenantDAO = unwritableTenantDAO{dao}
	}})
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errCertStoreDown)
	require.ErrorIs(t, err, errRecordUnwritable)
	assert.Zero(t, f.keyCount(t))

	fresh := f.replica(t)
	require.NotNil(t, tenantRecord(t, fresh, inspectedTenant).InspectionCA)
	require.NoError(t, fresh.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Nil(t, tenantRecord(t, fresh, inspectedTenant).InspectionCA)
}

// refusingBackend makes keys it then refuses: their custody cannot be read, or
// they cannot be opened. deleted runs once such a key is deleted.
type refusingBackend struct {
	xkms.Backend
	signerErr error
}

func (b refusingBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if b.signerErr != nil {
		return nil, b.signerErr
	}
	return b.Backend.Signer(ctx, attrs)
}

type refusingProvider struct {
	types.KeyProvider
	custody func() error
	deleted func()
}

func (p refusingProvider) KeyCustody(context.Context, *types.KeyAttributes) (types.KeyCustodyReport, error) {
	return types.KeyCustodyReport{StorageClass: types.StorageSoftware, Exportability: types.KeyNonExportable}, p.custody()
}

func (p refusingProvider) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	defer p.deleted()
	return p.KeyProvider.DeleteKey(ctx, attrs)
}

var errKeyRefused = errors.New("the new key did not answer")

// The key service deletes a key whose custody or signer fails before the
// creator hears of it. A process that stops right after that deletion has
// stored the end of the creation, so a service that never knew it and finds no
// key finishes the destruction.
func TestInspectionCA_StoppedAfterRefusedKeyDeleted(t *testing.T) {
	for name, refusal := range map[string]struct{ custody, signer error }{
		"custody": {custody: errKeyRefused},
		"signer":  {signer: errKeyRefused},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := callerCtx(inspectedTenant)
			f := newInspectionFixture(t)
			base, err := xkms.New(&xkms.BackendConfig{CertStorage: f.certStorage, Backend: refusingProvider{
				KeyProvider: f.base.KeyProvider(),
				custody:     func() error { return refusal.custody },
				deleted:     runtime.Goexit,
			}})
			require.NoError(t, err)
			svc := f.replica(t)
			svc.SetTenantCAKeys(keysOver(namedBackend{refusingBackend{base, refusal.signer}, ""}))
			stopped, returned := make(chan struct{}), false
			go func() {
				defer close(stopped)
				_, _ = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
				returned = true
			}()
			<-stopped
			require.False(t, returned, "the creator stops at the deletion of the key")
			require.Zero(t, f.keyCount(t))

			fresh := f.replica(t)
			require.NotNil(t, tenantRecord(t, fresh, inspectedTenant).InspectionCA)
			require.NoError(t, fresh.DestroyInspectionCA(ctx, inspectedTenant))
			assert.Nil(t, tenantRecord(t, fresh, inspectedTenant).InspectionCA)
		})
	}

	// While the end cannot be stored the key stays, and says it.
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	dao := svc.tenantDAO
	base, err := xkms.New(&xkms.BackendConfig{CertStorage: f.certStorage, Backend: refusingProvider{
		KeyProvider: f.base.KeyProvider(),
		custody: func() error {
			svc.tenantDAO = unwritableTenantDAO{dao}
			return errKeyRefused
		},
		deleted: func() {},
	}})
	require.NoError(t, err)
	svc.SetTenantCAKeys(keysOver(namedBackend{base, ""}))
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errKeyRefused)
	require.ErrorIs(t, err, errRecordUnwritable)
	require.Equal(t, 1, f.keyCount(t))
	require.NoError(t, f.replica(t).DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
}

// That another backend holds no key says nothing about a creation recorded in
// the first: the destroy is refused for the backend, not put off.
func TestInspectionCA_BackendChangedDuringCreation(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f, elsewhere := newInspectionFixture(t), newInspectionFixture(t)
	svc, other := f.replica(t), f.replica(t)
	other.SetTenantCAKeys(keysOver(namedBackend{elsewhere.base, "second"}))
	svc.SetTenantCAKeys(&faultyKeys{Service: f.keys, beforeCreate: func() {
		err := other.DestroyInspectionCA(ctx, inspectedTenant)
		assert.ErrorIs(t, err, kms.ErrKeyBackendChanged)
		assert.NotErrorIs(t, err, ErrInspectionCAStillCreating)
		assert.NotNil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
	}, afterCreate: runtime.Goexit})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_, _ = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	}()
	<-stopped
	require.NoError(t, f.replica(t).DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
}

// pairedPhone answers the requests of a phone backend.
type pairedPhone struct {
	base xkms.Backend
	mu   sync.Mutex
	keys map[string]crypto.Signer
	// refusals are the error codes it answers key generation with, by
	// algorithm.
	refusals map[string]int
	asked    []string
	// silent phones take a request for a key and give no answer in time.
	silent bool
	// unsent, when set, fails a request for a key before it is sent.
	unsent error
}

// makeKey makes an Ed25519 key, or an ECDSA P-256 one for any other algorithm.
func (p *pairedPhone) makeKey(t *testing.T, id, algorithm string) crypto.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	if algorithm == "EdDSA" {
		_, key, err = ed25519.GenerateKey(rand.Reader)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	require.NoError(t, err)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys[id] = key
	return key
}

func (p *pairedPhone) keyIDs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Collect(maps.Keys(p.keys))
}

func (p *pairedPhone) key(id string) (crypto.Signer, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := p.keys[id]
	if _, ok := key.(ed25519.PrivateKey); ok {
		return key, "EdDSA"
	}
	return key, "ES256"
}

// keysOnPhone returns a key service over a phone backend that phone answers.
func keysOnPhone(t *testing.T, device *pairedPhone) *backendkms.Service {
	t.Helper()
	device.keys = make(map[string]crypto.Signer)
	reply := func(result any) (*pairingproto.Response, error) {
		data, err := json.Marshal(result)
		return &pairingproto.Response{JSONRPC: pairingproto.JSONRPCVersion, ID: 1, Result: data}, err
	}
	refuse := func(code int) (*pairingproto.Response, error) {
		return &pairingproto.Response{JSONRPC: pairingproto.JSONRPCVersion, ID: 1, Error: &pairingproto.RPCError{Code: code, Message: "refused"}}, nil
	}
	provider, err := phone.NewBackend(&phone.Config{
		Transport:      phone.TransportBLE,
		DeviceAddress:  "AA:BB:CC:DD:EE:FF",
		NoiseStaticKey: types.SecretBytes("deadbeef01020304"),
		PhoneStaticKey: "cafebabe05060708",
		RequestTimeout: 200 * time.Millisecond,
	}, phone.SenderFunc(func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
		switch params := req.Params.(type) {
		case *pairingproto.LocalListKeysParams:
			var listed pairingproto.LocalListKeysResult
			for _, id := range device.keyIDs() {
				_, algorithm := device.key(id)
				listed.Keys = append(listed.Keys, pairingproto.KeyInfo{KeyID: id, Algorithm: algorithm})
			}
			return reply(listed)
		case *pairingproto.LocalGenerateKeyParams:
			if device.unsent != nil {
				return nil, phone.NotSent(device.unsent)
			}
			device.asked = append(device.asked, params.Algorithm)
			if code := device.refusals[params.Algorithm]; code != 0 {
				return refuse(code)
			}
			if device.silent {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			der, err := x509.MarshalPKIXPublicKey(device.makeKey(t, params.KeyID, params.Algorithm).Public())
			if err != nil {
				return nil, err
			}
			return reply(pairingproto.LocalGenerateKeyResult{KeyID: params.KeyID, PublicKeyDER: der, Algorithm: params.Algorithm})
		case *pairingproto.LocalGetKeyInfoParams:
			key, algorithm := device.key(params.KeyID)
			if key == nil {
				return refuse(pairingproto.ErrorCodeKeyNotFound)
			}
			return reply(pairingproto.LocalGetKeyInfoResult{KeyInfo: pairingproto.KeyInfo{KeyID: params.KeyID, Algorithm: algorithm}})
		case *pairingproto.LocalGetPublicKeyParams:
			key, algorithm := device.key(params.KeyID)
			if key == nil {
				return refuse(pairingproto.ErrorCodeKeyNotFound)
			}
			der, err := x509.MarshalPKIXPublicKey(key.Public())
			if err != nil {
				return nil, err
			}
			return reply(pairingproto.LocalGetPublicKeyResult{PublicKey: der, Format: "der", Algorithm: algorithm})
		case *pairingproto.LocalDeleteKeyParams:
			if key, _ := device.key(params.KeyID); key == nil {
				return refuse(pairingproto.ErrorCodeKeyNotFound)
			}
			device.mu.Lock()
			delete(device.keys, params.KeyID)
			device.mu.Unlock()
			return reply(pairingproto.LocalDeleteKeyResult{Deleted: true})
		case pairingproto.LocalSignParams:
			key, algorithm := device.key(params.KeyID)
			hash := crypto.SHA256
			if algorithm == "EdDSA" {
				hash = 0
			}
			signature, err := crypto.SignMessage(key, rand.Reader, params.Data, hash)
			if err != nil {
				return nil, err
			}
			return reply(pairingproto.LocalSignResult{Signature: signature, Algorithm: algorithm})
		}
		return nil, fmt.Errorf("unexpected request %s", req.Method)
	}))
	require.NoError(t, err)
	device.base, err = xkms.New(&xkms.BackendConfig{Backend: sealedProvider{provider}, CertStorage: storage.New()})
	require.NoError(t, err)
	return keysOver(namedBackend{device.base, ""})
}

// An algorithm the phone refuses is passed over for the next one allowed.
func TestInspectionCA_PhoneRefusesAlgorithm(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	svc := newInspectionFixture(t).replica(t)
	device := &pairedPhone{refusals: map[string]int{
		"ES256": pairingproto.ErrorCodeUnsupportedAlg,
		"ES384": pairingproto.ErrorCodeUnsupportedAlg,
		"ES512": pairingproto.ErrorCodeUnsupportedAlg,
	}}
	svc.SetTenantCAKeys(keysOnPhone(t, device))

	made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err, "asked for %v", device.asked)
	assert.Equal(t, "Ed25519", made.KeyAlgorithm)
	assert.Equal(t, "ES256", device.asked[0])
	assert.Len(t, device.keyIDs(), 1)
	require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Empty(t, device.keyIDs())
}

// endingBackend ends the request between the key service's last look at it and
// the phone's.
type endingBackend struct {
	xkms.Backend
	end func()
}

func (b endingBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.end()
	return b.Backend.GenerateECDSA(ctx, attrs)
}

// A request for a key that was not sent leaves nothing to wait for: the
// reservation goes, and an authority can be made again.
func TestInspectionCA_PhoneNotAsked(t *testing.T) {
	errRegistry := errors.New("the device registry did not answer")
	for name, want := range map[string]error{
		"registry": errRegistry, "registry too late": context.DeadlineExceeded, "cancelled": context.Canceled,
	} {
		t.Run(name, func(t *testing.T) {
			svc := newInspectionFixture(t).replica(t)
			device := &pairedPhone{}
			keys := keysOnPhone(t, device)
			svc.SetTenantCAKeys(keys)
			ctx, cancel := context.WithCancel(callerCtx(inspectedTenant))
			defer cancel()
			if name == "cancelled" {
				svc.SetTenantCAKeys(keysOver(namedBackend{endingBackend{device.base, cancel}, ""}))
			} else {
				device.unsent = want
			}
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.ErrorIs(t, err, want)
			require.NotErrorIs(t, err, ErrInspectionCAStillCreating)
			assert.Empty(t, device.asked)
			assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)

			device.unsent = nil
			svc.SetTenantCAKeys(keys)
			_, err = svc.CreateInspectionCA(callerCtx(inspectedTenant), inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.NotErrorIs(t, err, ErrInspectionCAStillCreating)
			assert.NotEmpty(t, device.asked, "the next creation asks the phone")
		})
	}
}

// A phone that gave no answer in time may still make the key: the reservation
// stays, so the key is named when it turns up.
func TestInspectionCA_PhoneDoesNotAnswer(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	device := &pairedPhone{silent: true}
	keys := keysOnPhone(t, device)
	svc.SetTenantCAKeys(keys)

	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorIs(t, err, ErrInspectionCAStillCreating)
	assert.Len(t, device.asked, 1)
	left := tenantRecord(t, svc, inspectedTenant).InspectionCA
	require.NotNil(t, left)
	assert.Equal(t, entities.CAStatusCreating, left.Status)
	assert.NotNil(t, left.CreatingUntil)

	other := f.replica(t)
	other.SetTenantCAKeys(keys)
	for _, replica := range []*TenantAwareAdminService{svc, other} {
		require.ErrorIs(t, replica.DestroyInspectionCA(ctx, inspectedTenant), ErrInspectionCAStillCreating)
	}

	// The owner of the phone confirms the request only now.
	device.makeKey(t, backendkms.KeyName(inspectedTenant, left.ID), "ES256")
	require.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Empty(t, device.keyIDs())
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
}

// A refusal is an answer: no key comes of it and nothing stays reserved.
func TestInspectionCA_PhoneRefuses(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	svc := newInspectionFixture(t).replica(t)
	device := &pairedPhone{refusals: map[string]int{"ES256": pairingproto.ErrorCodeUserCancelled}}
	svc.SetTenantCAKeys(keysOnPhone(t, device))

	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, phone.ErrUserCancelled)
	require.NotErrorIs(t, err, ErrInspectionCAStillCreating)
	assert.Equal(t, []string{"ES256"}, device.asked)
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
}

// The key of the authority is deleted once, by the path that has the backend
// confirm it.
func TestDeleteTenant_InspectionKeyDeletedOnce(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			keys := &faultyKeys{Service: f.keys}
			svc.SetTenantCAKeys(keys)
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.NoError(t, err)
			inventory, err := svc.tenantCAKeyInventory(ctx, inspectedTenant)
			require.NoError(t, err)
			others := int32(len(inventory) - 1)
			require.NoError(t, deleter(svc, tenants)(ctx, inspectedTenant))
			assert.EqualValues(t, 1, keys.deletes.Load())
			assert.Equal(t, others, keys.deletesCA.Load())
			assert.Zero(t, f.keyCount(t))
		})
	}
}

// Another replica makes the tenant again, with an authority and an ACME
// account, between two steps of a creation under the same ID: the creation is
// refused and takes nothing of the new tenant.
func TestCreateTenant_MadeByAnotherReplicaMeanwhile(t *testing.T) {
	ctx := platformCtx()
	for name, answers := range map[string]int{"after the first check": 1, "after the second check": 2} {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "first"})
			require.NoError(t, err)
			keys := &faultyKeys{Service: f.keys, deleteErr: errDeleteDown}
			svc.SetTenantCAKeys(keys)
			require.ErrorIs(t, svc.DeleteTenant(ctx, inspectedTenant), errDeleteDown)
			keys.deleteErr = nil
			accounts, err := f.factory.AccountDAO()
			require.NoError(t, err)
			require.NoError(t, accounts.Save(ctx, &entities.ACMEAccount{ID: 601, TenantID: inspectedTenant, Key: "left"}))

			other := f.replica(t)
			other.SetTenantService(unlockedTenants{tenants})
			var made *InspectionCAInfo
			tenants.afterGet = func() {
				if answers--; answers > 0 {
					return
				}
				tenants.afterGet = nil
				createInspectedTenant(t, other)
				made, err = other.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "second"})
				assert.NoError(t, err)
				assert.NoError(t, accounts.Save(ctx, &entities.ACMEAccount{ID: 602, TenantID: inspectedTenant, Key: "new"}))
			}
			_, err = svc.CreateTenant(ctx, inspectedTenantRequest())
			require.ErrorIs(t, err, ErrTenantAlreadyExists)

			require.NotNil(t, made)
			read, err := svc.GetInspectionCA(ctx, inspectedTenant)
			require.NoError(t, err)
			assert.Equal(t, made.ID, read.ID)
			assert.Equal(t, entities.CAStatusActive, read.Status)
			assert.Equal(t, 1, f.keyCount(t))
			kept, err := accounts.Get(ctx, 602)
			require.NoError(t, err, "the new tenant's account is its own")
			assert.Equal(t, "new", kept.Key)
			assert.Equal(t, 1, countAll(t, accounts))
		})
	}
}

// What was written after the leftovers were read is not removed with them.
func TestLeftTenantACME_ChangedAfterRead(t *testing.T) {
	ctx := platformCtx()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	accounts, err := f.factory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, accounts.Save(ctx, &entities.ACMEAccount{ID: 611, TenantID: inspectedTenant, Key: "left"}))
	remove, err := svc.leftTenantACME(ctx, inspectedTenant)
	require.NoError(t, err)
	require.NoError(t, accounts.Save(ctx, &entities.ACMEAccount{ID: 611, TenantID: inspectedTenant, Key: "new"}))
	require.ErrorIs(t, remove(ctx), errLeftoverChanged)
	assert.Equal(t, 1, countAll(t, accounts))

	remove, err = svc.leftTenantACME(ctx, inspectedTenant)
	require.NoError(t, err)
	require.NoError(t, remove(ctx))
	require.NoError(t, remove(ctx), "what is gone is removed")
	assert.Zero(t, countAll(t, accounts))
}

// No tenant is made while the record left under its ID cannot be read: it may
// name a key.
func TestCreateTenant_RecordUnreadable(t *testing.T) {
	ctx := platformCtx()
	f := newInspectionFixture(t)
	svc, tenants := f.liveTenant(t)
	delete(tenants.tenants, inspectedTenant)
	dao := svc.tenantDAO
	svc.tenantDAO = unreadableTenantDAO{dao}
	_, err := svc.CreateTenant(ctx, inspectedTenantRequest())
	require.ErrorIs(t, err, errRecordUnreadable)
	assert.NotContains(t, tenants.tenants, inspectedTenant)
	require.ErrorIs(t, svc.CreateTenantRecord(ctx, inspectedTenant, "Again", nil), errRecordUnreadable)
	_, err = svc.leftRecord(ctx, inspectedTenant)
	require.ErrorIs(t, err, errRecordUnreadable)

	svc.tenantDAO = dao
	left, err := svc.leftRecord(ctx, "tenant-without-record")
	require.NoError(t, err)
	assert.Nil(t, left)
	createInspectedTenant(t, svc)
}

// The mark of a deletion that began stands for a tenant without a record too.
func TestDeleteTenant_CreationAfterItBeganWithoutRecord(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			require.NoError(t, svc.tenantDAO.Delete(ctx, tenantRecord(t, svc, inspectedTenant)))
			other := f.replica(t)
			other.SetTenantService(tenants)
			tenants.beforeDelete = func() {
				_, err := other.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
				assert.ErrorIs(t, err, ErrTenantDeleted)
			}
			require.NoError(t, deleter(svc, tenants)(ctx, inspectedTenant))
			record, err := svc.TenantRecord(ctx, inspectedTenant)
			require.NoError(t, err)
			assert.Nil(t, record)
			assert.Zero(t, f.keyCount(t))
		})
	}
}

// A tenant is not deleted when its record does not take the mark.
func TestDeleteTenant_NotMarked(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			dao := svc.tenantDAO
			svc.tenantDAO = unwritableTenantDAO{dao}
			require.Error(t, deleter(svc, tenants)(ctx, inspectedTenant))
			assert.Contains(t, tenants.tenants, inspectedTenant)
			svc.tenantDAO = dao
			require.NoError(t, deleter(svc, tenants)(ctx, inspectedTenant))
			assert.NotContains(t, tenants.tenants, inspectedTenant)
		})
	}
}

// A deletion that fails lifts its hold, and only its own. The hold of one whose
// service stopped stays until the tenant is deleted.
func TestDeleteTenant_FailedLiftsItsMark(t *testing.T) {
	ctx := platformCtx()
	errDown := errors.New("tenant deletion down")
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			deleteTenant := deleter(svc, tenants)
			tenants.deleteErr = errDown
			require.ErrorContains(t, deleteTenant(ctx, inspectedTenant), errDown.Error())
			assert.Empty(t, tenantRecord(t, svc, inspectedTenant).InspectionHolds)
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.NoError(t, err, "the tenant lives on")
			require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))

			// Another replica's deletion begins while this one fails.
			other := f.replica(t)
			other.SetTenantService(tenants)
			tenants.beforeDelete = func() { assert.NotNil(t, other.PrepareTenantRelease(ctx, inspectedTenant)) }
			require.ErrorContains(t, deleteTenant(ctx, inspectedTenant), errDown.Error())
			_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.ErrorIs(t, err, ErrTenantDeleted)

			assert.Len(t, tenantRecord(t, svc, inspectedTenant).InspectionHolds, 1)

			// That replica stops there. Deleting the tenant again finishes.
			tenants.beforeDelete, tenants.deleteErr = nil, nil
			require.NoError(t, deleteTenant(ctx, inspectedTenant))
			assert.NotContains(t, tenants.tenants, inspectedTenant)
		})
	}
}

func TestUnexpiredInspectionCAs(t *testing.T) {
	now := time.Now()
	live := &entities.TenantInspectionCA{ID: "live", NotAfter: now.Add(time.Hour)}
	expired := &entities.TenantInspectionCA{ID: "expired", NotAfter: now.Add(-time.Hour)}
	assert.Equal(t, []*entities.TenantInspectionCA{live}, unexpiredInspectionCAs([]*entities.TenantInspectionCA{expired, nil, live}, now))
}

// A backend whose deletions are not final is refused before anything is
// written. An authority made there before stays recorded as revoked, since its
// key is not yet gone for good.
func TestInspectionCA_BackendDefersDeletion(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	keys := &faultyKeys{Service: f.keys, deferred: true}
	svc.SetTenantCAKeys(keys)
	for _, algorithm := range []string{"", "ECDSA-P384"} {
		_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x", KeyAlgorithm: algorithm})
		require.ErrorIs(t, err, kms.ErrKeyDeletionDeferred)
	}
	assert.Zero(t, f.keyCount(t))
	record, err := svc.TenantRecord(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Nil(t, record, "a refusal leaves no record behind")

	keys.deferred = false
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)
	oldRecord(t, svc, inspectedTenant)
	keys.deferred = true
	for range 2 {
		require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), kms.ErrKeyDeletionDeferred)
		assert.Zero(t, f.keyCount(t))
		kept := tenantRecord(t, svc, inspectedTenant).InspectionCA
		require.NotNil(t, kept)
		assert.Equal(t, "revoked", string(kept.Status))
	}
}

// awsProvider is a provider that only schedules a deletion: the name of the
// key then leads to it no more, and only its ID still does.
type awsProvider struct {
	types.KeyProvider
	// scheduled is called when the deletion of a key is.
	scheduled        func()
	deletes          int
	idErr, answerErr error
	destroyed        bool
}

const awsKeyID = "arn:aws:kms:us-east-1:111122223333:key/1"

func (p *awsProvider) Type() types.BackendType { return types.BackendTypeAWSKMS }

func (p *awsProvider) KeyDestructionID(context.Context, *types.KeyAttributes) (string, error) {
	if p.idErr == nil && p.deletes > 0 {
		return "", backend.ErrKeyNotFound
	}
	return awsKeyID, p.idErr
}

func (p *awsProvider) KeyDestroyed(_ context.Context, id string) (bool, error) {
	if id != awsKeyID {
		return false, fmt.Errorf("asked for key %q", id)
	}
	return p.destroyed, p.answerErr
}

func (p *awsProvider) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	p.deletes++
	p.scheduled()
	return p.KeyProvider.DeleteKey(ctx, attrs)
}

// An authority made in a cloud KMS before such backends were refused is
// finished by a repeated destruction once the provider says that its key is
// destroyed. The provider's ID of the key is in the record before the deletion
// is scheduled, and any other answer keeps the authority there.
func TestDestroyInspectionCA_CloudKeyFinishes(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	made, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)
	oldRecord(t, svc, inspectedTenant)

	provider, err := software.NewBackend(&software.Config{KeyStorage: f.keyStorage})
	require.NoError(t, err)
	cloud := &awsProvider{KeyProvider: provider}
	cloud.scheduled = func() {
		assert.Equal(t, awsKeyID, tenantRecord(t, svc, inspectedTenant).InspectionCA.ProviderKeyID, "recorded before the deletion is scheduled")
	}
	base, err := xkms.New(&xkms.BackendConfig{Backend: cloud, CertStorage: f.certStorage})
	require.NoError(t, err)
	svc.SetTenantCAKeys(keysOver(namedBackend{base, ""}))
	kept := func(providerKeyID string, deletes int) {
		t.Helper()
		left := tenantRecord(t, svc, inspectedTenant).InspectionCA
		require.NotNil(t, left)
		assert.Equal(t, made.ID, left.ID)
		assert.Equal(t, entities.CAStatusRevoked, left.Status)
		assert.Equal(t, providerKeyID, left.ProviderKeyID)
		assert.Equal(t, deletes, cloud.deletes)
	}
	errDown := errors.New("provider down")

	// The key cannot be named, or its ID not be written: nothing is scheduled.
	cloud.idErr = errDown
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), errDown)
	kept("", 0)
	cloud.idErr = nil
	records := svc.tenantDAO
	svc.tenantDAO = &idRefusingDAO{GenericDAO: records, err: errDown}
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), errDown)
	svc.tenantDAO = records
	kept("", 0)

	// Scheduled, and still so when asked again.
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), kms.ErrKeyDeletionDeferred)
	kept(awsKeyID, 1)
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), kms.ErrKeyDeletionDeferred)
	kept(awsKeyID, 2)
	cloud.answerErr = errDown
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), errDown)
	kept(awsKeyID, 2)

	cloud.answerErr, cloud.destroyed = nil, true
	require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
	record := tenantRecord(t, svc, inspectedTenant)
	assert.Nil(t, record.InspectionCA)
	require.Len(t, record.RevokedInspectionCAs, 1)
	assert.Equal(t, made.SerialNumber, record.RevokedInspectionCAs[0].SerialNumber)
}

// inspectedHoldings gives the live tenant a role of its own and a root CA, the
// things its deletion releases, and returns how many of each are left.
func (f *inspectionFixture) inspectedHoldings(t *testing.T, svc *TenantAwareAdminService) (left func() (roles, keys int)) {
	t.Helper()
	_, err := svc.CreateTenantRole(context.Background(), inspectedTenant, &db.CreateRoleRequest{Name: "inspected-role", Permissions: []string{"keys:get"}})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(platformCtx(), inspectedTenant, CreateTenantRootCARequest{CommonName: "Inspected Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	left = func() (roles, keys int) {
		t.Helper()
		listed, err := f.qrdb.Roles().ListRoles(qrdbsdk.ContextWithTenant(context.Background(), inspectedTenant), &db.ListRolesRequest{TenantID: inspectedTenant})
		require.NoError(t, err)
		for _, role := range listed.Roles {
			if role.Name == "inspected-role" {
				roles++
			}
		}
		return roles, f.keyCount(t)
	}
	roles, keys := left()
	require.Equal(t, []int{1, 1}, []int{roles, keys})
	return left
}

// afterRead runs do once, behind the nth answer to a read of the tenant.
func (h *hookedTenants) afterRead(n int, do func()) {
	h.afterGet = func() {
		if n--; n == 0 {
			h.afterGet = nil
			do()
		}
	}
}

// Another replica deletes the tenant while this one prepares its deletion:
// nothing of it comes back, no record is left that would keep a later tenant
// from its authority, and nothing is asked of go-qrdb.
func TestDeleteTenant_GoneDuringPreparation(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		for reads, why := range map[int]string{1: "before its record is held", 2: "after it was found alive"} {
			t.Run(name+"/"+why, func(t *testing.T) {
				f := newInspectionFixture(t)
				svc, tenants := f.liveTenant(t)
				left := f.inspectedHoldings(t, svc)
				other := f.replica(t)
				other.SetTenantService(unlockedTenants{tenants})
				tenants.afterRead(reads, func() {
					assert.NoError(t, other.DeleteTenant(ctx, inspectedTenant))
					tenants.beforeDelete = func() { t.Error("a tenant that is gone was deleted by its ID") }
				})
				err := deleter(svc, tenants)(ctx, inspectedTenant)
				if reads == 1 {
					assert.Error(t, err, "the other replica left nothing to delete")
				} else {
					assert.NoError(t, err, "the record this deletion wrote is removed")
				}
				record, err := svc.TenantRecord(ctx, inspectedTenant)
				require.NoError(t, err)
				assert.Nil(t, record)
				roles, keys := left()
				assert.Equal(t, []int{0, 0}, []int{roles, keys})

				tenants.beforeDelete = nil
				createInspectedTenant(t, svc)
				_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "next"})
				require.NoError(t, err)
			})
		}
	}
}

// Another replica deletes the tenant and makes one again under its ID while
// this one prepares the deletion: the new tenant stays with all it has, and the
// caller is told that its tenant was replaced.
func TestDeleteTenant_ReplacedDuringPreparation(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		for reads, why := range map[int]string{1: "before its record is held", 2: "after it was found alive"} {
			t.Run(name+"/"+why, func(t *testing.T) {
				f := newInspectionFixture(t)
				svc, tenants := f.liveTenant(t)
				first := *tenants.tenants[inspectedTenant]
				other := f.replica(t)
				other.SetTenantService(unlockedTenants{tenants})
				accounts, err := f.factory.AccountDAO()
				require.NoError(t, err)
				var made *InspectionCAInfo
				var left func() (roles, keys int)
				tenants.afterRead(reads, func() {
					assert.NoError(t, other.DeleteTenant(ctx, inspectedTenant))
					createInspectedTenant(t, other)
					left = f.inspectedHoldings(t, other)
					made, err = other.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "second"})
					assert.NoError(t, err)
					assert.NoError(t, accounts.Save(ctx, &entities.ACMEAccount{ID: 603, TenantID: inspectedTenant, Key: "new"}))
				})
				err = deleter(svc, tenants)(ctx, inspectedTenant)
				require.ErrorContains(t, err, "another one made under its ID meanwhile")
				if name == "admin" {
					require.ErrorIs(t, err, ErrTenantReplaced)
				}

				second := tenants.tenants[inspectedTenant]
				require.NotNil(t, second, "the replacement stays")
				assert.False(t, second.CreatedAt.Equal(first.CreatedAt))
				roles, keys := left()
				assert.Equal(t, []int{1, 2}, []int{roles, keys})
				assert.Equal(t, 1, countAll(t, accounts))
				record := tenantRecord(t, svc, inspectedTenant)
				assert.Empty(t, record.InspectionHolds)
				require.NotNil(t, record.InspectionCA)
				assert.Equal(t, made.ID, record.InspectionCA.ID)
				assert.Equal(t, entities.CAStatusActive, record.InspectionCA.Status)

				require.NoError(t, deleter(svc, tenants)(ctx, inspectedTenant), "asked again, the deletion is of the new tenant")
				assert.NotContains(t, tenants.tenants, inspectedTenant)
			})
		}
	}
}

// While a failed deletion may still take effect the tenant keeps its hold and
// everything it has. Once it took effect a repeated deletion releases it all.
func TestDeleteTenant_OutcomeUnknown(t *testing.T) {
	errCut, errUnread := errors.New("connection cut"), errors.New("tenant service down")
	for name, deleter := range tenantDeleters {
		for why, tc := range map[string]struct {
			deleteErr, getErr error
			cancel            bool
		}{
			"timed out":              {deleteErr: fmt.Errorf("delete: %w", context.DeadlineExceeded)},
			"torn down in part":      {deleteErr: &qrdbsdk.TenantTeardownError{TenantID: inspectedTenant, Err: errCut}},
			"tenant cannot be read":  {deleteErr: errCut, getErr: errUnread},
			"caller gone meanwhile":  {deleteErr: errCut, cancel: true},
			"cancelled in the store": {deleteErr: fmt.Errorf("delete: %w", context.Canceled)},
		} {
			t.Run(name+"/"+why, func(t *testing.T) {
				f := newInspectionFixture(t)
				svc, tenants := f.liveTenant(t)
				left := f.inspectedHoldings(t, svc)
				ctx, cancel := context.WithCancel(platformCtx())
				defer cancel()
				tenants.beforeDelete = func() {
					tenants.deleteErr, tenants.getErr = tc.deleteErr, tc.getErr
					if tc.cancel {
						cancel()
					}
				}
				require.ErrorContains(t, deleter(svc, tenants)(ctx, inspectedTenant), tc.deleteErr.Error())
				tenants.beforeDelete, tenants.deleteErr, tenants.getErr = nil, nil, nil

				roles, keys := left()
				assert.Equal(t, []int{1, 1}, []int{roles, keys}, "nothing is released on doubt")
				assert.Len(t, tenantRecord(t, svc, inspectedTenant).InspectionHolds, 1)
				_, err := svc.CreateInspectionCA(platformCtx(), inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
				require.ErrorIs(t, err, ErrTenantDeleted)

				// go-qrdb commits after all, and the deletion is asked for again
				// of a service that knows nothing of the first.
				require.NoError(t, tenants.fakeTenantServicer.DeleteTenant(ctx, inspectedTenant))
				again := f.replica(t)
				again.SetTenantService(tenants)
				require.NoError(t, deleter(again, tenants)(platformCtx(), inspectedTenant))
				roles, keys = left()
				assert.Equal(t, []int{0, 0}, []int{roles, keys})
				record, err := svc.TenantRecord(platformCtx(), inspectedTenant)
				require.NoError(t, err)
				assert.Nil(t, record)
			})
		}
	}
}

// go-qrdb deletes the tenant and answers an error, and the tenant is made again
// before this replica looks: what it releases is the earlier tenant's alone.
func TestDeleteTenant_MadeAgainAfterCommit(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			accounts, err := f.factory.AccountDAO()
			require.NoError(t, err)
			other := f.replica(t)
			other.SetTenantService(unlockedTenants{tenants})
			var made *InspectionCAInfo
			tenants.beforeDelete = func() {
				tenants.beforeDelete = nil
				assert.NoError(t, tenants.fakeTenantServicer.DeleteTenant(ctx, inspectedTenant))
				createInspectedTenant(t, other)
				made, err = other.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "second"})
				assert.NoError(t, err)
				assert.NoError(t, accounts.Save(ctx, &entities.ACMEAccount{ID: 606, TenantID: inspectedTenant, Key: "new"}))
				tenants.deleteErr = context.DeadlineExceeded
			}
			require.ErrorContains(t, deleter(svc, tenants)(ctx, inspectedTenant), context.DeadlineExceeded.Error())
			require.Contains(t, tenants.tenants, inspectedTenant)
			assert.Equal(t, 1, f.keyCount(t))
			assert.Equal(t, 1, countAll(t, accounts))
			record := tenantRecord(t, svc, inspectedTenant)
			assert.Empty(t, record.InspectionHolds)
			require.NotNil(t, record.InspectionCA)
			assert.Equal(t, made.ID, record.InspectionCA.ID)
		})
	}
}

// Two deletions of one tenant overlap. The first one's failure lifts its own
// hold and leaves the second's.
func TestDeleteTenant_Overlapping(t *testing.T) {
	ctx := platformCtx()
	errDown := errors.New("tenant deletion down")
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			other := f.replica(t)
			other.SetTenantService(unlockedTenants{tenants})
			begun, goOn, second := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			var calls atomic.Int32
			tenants.beforeDelete = func() {
				if calls.Add(1) == 2 {
					close(begun)
					<-goOn
					return
				}
				go func() { second <- deleter(other, unlockedTenants{tenants})(ctx, inspectedTenant) }()
				<-begun
				assert.Len(t, tenantRecord(t, svc, inspectedTenant).InspectionHolds, 2)
				tenants.deleteErr = errDown
			}
			require.ErrorContains(t, deleter(svc, tenants)(ctx, inspectedTenant), errDown.Error())

			assert.Len(t, tenantRecord(t, svc, inspectedTenant).InspectionHolds, 1)
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			assert.ErrorIs(t, err, ErrTenantDeleted, "the second deletion is still under way")
			tenants.deleteErr = nil
			close(goOn)
			require.NoError(t, <-second)
			assert.NotContains(t, tenants.tenants, inspectedTenant)
			assert.Zero(t, f.keyCount(t))
			record, err := svc.TenantRecord(ctx, inspectedTenant)
			require.NoError(t, err)
			assert.Nil(t, record)
		})
	}
}

// The deletion of a key that a stopped creator made is interrupted after the
// backend deleted it. A service that knows nothing of the creator, and finds no
// key any more, finishes.
func TestInspectionCA_LateKeyDeletionInterrupted(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	creator := f.replica(t)
	creator.SetTenantCAKeys(&faultyKeys{Service: f.keys, afterCreate: runtime.Goexit})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_, _ = creator.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	}()
	<-stopped
	require.Equal(t, 1, f.keyCount(t))

	first := f.replica(t)
	first.SetTenantCAKeys(&faultyKeys{Service: f.keys, deletedErr: errDeleteDown})
	require.ErrorIs(t, first.DestroyInspectionCA(ctx, inspectedTenant), errDeleteDown)
	require.Zero(t, f.keyCount(t))
	kept := tenantRecord(t, first, inspectedTenant).InspectionCA
	require.NotNil(t, kept)
	assert.Equal(t, entities.CAStatusRevoked, kept.Status)
	assert.Nil(t, kept.CreatingUntil)

	require.NoError(t, f.replica(t).DestroyInspectionCA(ctx, inspectedTenant))
	assert.Nil(t, tenantRecord(t, first, inspectedTenant).InspectionCA)
}

// A key recorded before backends were named is found and deleted though the
// backend makes no key of its size today.
func TestInspectionCA_RecordedKeyNoLongerGenerated(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x", KeyAlgorithm: "RSA-3072"})
	require.NoError(t, err)
	oldRecord(t, svc, inspectedTenant)

	provider, err := software.NewBackend(&software.Config{KeyStorage: f.keyStorage})
	require.NoError(t, err)
	today, err := xkms.New(&xkms.BackendConfig{Backend: limitedProvider{sealedProvider{provider}, types.KeyAlgorithms{RSAKeySizes: []int{2048}}}, CertStorage: f.certStorage})
	require.NoError(t, err)
	keys := keysOver(namedBackend{today, ""})
	_, _, err = keys.NonExportableBackend(ctx, inspectedTenant, "RSA-3072")
	require.ErrorIs(t, err, kms.ErrInvalidInput)
	svc.SetTenantCAKeys(keys)
	require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
}

// The server's default backend changes from the one that holds the key to
// another and back while the authority is destroyed. The record names the one
// that holds the key, or none, and never the other.
func TestInspectionCA_DefaultBackendChangesAndReturns(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	for at := 1; at <= 3; at++ {
		t.Run(fmt.Sprintf("changed for answer %d", at), func(t *testing.T) {
			f, elsewhere := newInspectionFixture(t), newInspectionFixture(t)
			svc := f.replica(t)
			answers, changed := 0, 0
			svc.SetTenantCAKeys(backendkms.New(func() (xkms.Backend, error) {
				if answers++; answers == changed {
					return namedBackend{elsewhere.base, "second"}, nil
				}
				return namedBackend{f.base, "first"}, nil
			}))
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.NoError(t, err)
			oldRecord(t, svc, inspectedTenant)

			answers, changed = 0, at
			if err := svc.DestroyInspectionCA(ctx, inspectedTenant); err != nil {
				require.ErrorIs(t, err, kms.ErrKeyBackendChanged)
				assert.Contains(t, []string{"", "software:first@here"}, tenantRecord(t, svc, inspectedTenant).InspectionCA.KeyBackend)
				assert.Equal(t, 1, f.keyCount(t))
				require.NoError(t, svc.DestroyInspectionCA(ctx, inspectedTenant), "the backend is back")
			} else {
				require.Less(t, answers, at, "the backend that changed was asked")
			}
			assert.Zero(t, f.keyCount(t))
			assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
		})
	}
}

// The core creation removes what an earlier tenant left before go-qrdb makes
// the new one, and nothing after: what is written once the tenant is there is
// the new tenant's.
func TestCreateTenant_CoreCleansBeforeCreation(t *testing.T) {
	ctx := platformCtx()
	f := newInspectionFixture(t)
	svc, tenants := f.liveTenant(t)
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "first"})
	require.NoError(t, err)
	keys := &faultyKeys{Service: f.keys, deleteErr: errDeleteDown}
	svc.SetTenantCAKeys(keys)
	require.ErrorIs(t, svc.DeleteTenant(ctx, inspectedTenant), errDeleteDown)
	accounts, err := f.factory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, accounts.Save(ctx, &entities.ACMEAccount{ID: 604, TenantID: inspectedTenant, Key: "left"}))

	core := &xkms.XKMSService{}
	core.SetTenantRecords(svc)
	core.SetTenantService(tenants)
	create := func() error {
		_, err := core.CreateTenantWithAdmin(ctx, &transport.CreateTenantRequest{ID: inspectedTenant, Name: "Inspected"},
			xkms.TenantFirstAdmin{Username: testAdminUsername, KeyFingerprint: testAdminKeyFingerprint()}, nil)
		return err
	}
	require.ErrorIs(t, create(), errDeleteDown)
	assert.NotContains(t, tenants.tenants, inspectedTenant, "no tenant is made while the earlier one's key is left")

	keys.deleteErr = nil
	tenants.afterCreate = func() {
		assert.Zero(t, countAll(t, accounts), "the earlier tenant's account is gone")
		assert.Zero(t, f.keyCount(t), "and so is its key")
		assert.NoError(t, accounts.Save(ctx, &entities.ACMEAccount{ID: 605, TenantID: inspectedTenant, Key: "new"}))
	}
	require.NoError(t, create())
	kept, err := accounts.Get(ctx, 605)
	require.NoError(t, err, "the new tenant's account stays")
	assert.Equal(t, "new", kept.Key)
	assert.Equal(t, 1, countAll(t, accounts))
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)
}

// A caller that goes away once the deletion has committed does not keep the
// tenant's roles, keys and record alive.
func TestDeleteTenant_CallerGoneAfterCommit(t *testing.T) {
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			_, err := svc.CreateInspectionCA(platformCtx(), inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.NoError(t, err)
			require.NoError(t, svc.DestroyInspectionCA(platformCtx(), inspectedTenant))
			left := f.inspectedHoldings(t, svc)
			svc.tenantDAO = contextTenantDAO{svc.tenantDAO}
			ctx, cancel := context.WithCancel(platformCtx())
			defer cancel()
			tenants.beforeDelete = cancel
			require.NoError(t, deleter(svc, tenants)(ctx, inspectedTenant))
			roles, keys := left()
			assert.Equal(t, []int{0, 0}, []int{roles, keys})
			record, err := svc.TenantRecord(platformCtx(), inspectedTenant)
			require.NoError(t, err)
			assert.Nil(t, record)
		})
	}
}

// contextTenantDAO answers nothing to a context that has ended, as a store
// behind a network does.
type contextTenantDAO struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
}

func (d contextTenantDAO) Get(ctx context.Context, id uint64) (*entities.Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d.GenericDAO.Get(ctx, id)
}

// A tenant made under the ID on another replica, with a root CA under the name
// every tenant's has, waits until a deletion has released the earlier tenant:
// one that deletes it, and one that finds it gone and finishes the release.
func TestDeleteTenant_CreationWaitsForRelease(t *testing.T) {
	ctx := platformCtx()
	for name, deleter := range tenantDeleters {
		for _, gone := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/gone=%t", name, gone), func(t *testing.T) {
				f := newInspectionFixture(t)
				svc, tenants := f.liveTenant(t)
				left := f.inspectedHoldings(t, svc)
				leases, other := leaselocktest.New(), f.replica(t)
				replica := func() leasedTenants {
					return leasedTenants{tenants, leaselock.New(leases, "tenants/", time.Minute)}
				}
				own := replica()
				svc.SetTenantService(own)
				other.SetTenantService(replica())

				made := make(chan error, 1)
				create := func() {
					go func() {
						_, err := other.CreateTenant(ctx, inspectedTenantRequest())
						if err == nil {
							_, err = other.CreateTenantRootCA(ctx, inspectedTenant, CreateTenantRootCARequest{CommonName: "Second Root", KeyAlgorithm: "ECDSA"})
						}
						made <- err
					}()
					select {
					case err := <-made:
						t.Errorf("the creation did not wait: %v", err)
						made <- err
					case <-time.After(200 * time.Millisecond):
					}
				}
				if gone {
					require.NoError(t, tenants.fakeTenantServicer.DeleteTenant(ctx, inspectedTenant))
					tenants.afterRead(1, create)
				} else {
					tenants.beforeDelete = create
				}
				require.NoError(t, deleter(svc, own)(ctx, inspectedTenant))
				require.NoError(t, <-made)
				_, keys := left()
				assert.Equal(t, 1, keys, "the new tenant's root key is left alone, the earlier one's is gone")
				assert.Contains(t, tenants.tenants, inspectedTenant)
			})
		}
	}
}

// A deletion that finds the tenant gone and then cannot read whether it still
// is keeps the record, which alone lists the CA keys, and asked again
// releases them.
func TestDeleteTenant_ReleaseReadFails(t *testing.T) {
	ctx := platformCtx()
	errUnread := errors.New("tenant service down")
	for name, deleter := range tenantDeleters {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc, tenants := f.liveTenant(t)
			left := f.inspectedHoldings(t, svc)
			require.NoError(t, tenants.fakeTenantServicer.DeleteTenant(ctx, inspectedTenant))

			tenants.afterRead(1, func() { tenants.getErr = errUnread })
			require.ErrorContains(t, deleter(svc, tenants)(ctx, inspectedTenant), errUnread.Error())
			tenants.getErr = nil
			_, keys := left()
			assert.Equal(t, 1, keys)
			tenantRecord(t, svc, inspectedTenant)

			require.NoError(t, deleter(svc, tenants)(ctx, inspectedTenant))
			_, keys = left()
			assert.Zero(t, keys)
			record, err := svc.TenantRecord(ctx, inspectedTenant)
			require.NoError(t, err)
			assert.Nil(t, record)
		})
	}
}

// nthGetFails fails the nth read of a tenant record, and no other.
type nthGetFails struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
	n   int
	err error
}

func (d *nthGetFails) Get(ctx context.Context, id uint64) (*entities.Tenant, error) {
	if d.n--; d.n == 0 {
		return nil, d.err
	}
	return d.GenericDAO.Get(ctx, id)
}

// issuingHoldings gives the inspected tenant a role, a root and an
// intermediate CA, and returns what is left of them and a replica to which the
// tenant's record alone names the intermediate.
func (f *inspectionFixture) issuingHoldings(t *testing.T) (*TenantAwareAdminService, *hookedTenants, func() (roles, keys int)) {
	t.Helper()
	svc, tenants := f.liveTenant(t)
	left := f.inspectedHoldings(t, svc)
	_, err := svc.CreateTenantIntermediateCA(platformCtx(), inspectedTenant, CreateTenantIntermediateCARequest{
		CommonName: "Inspected Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err)
	fresh := f.replica(t)
	fresh.SetTenantService(tenants)
	_, keys := left()
	require.Equal(t, 2, keys)
	return fresh, tenants, left
}

// The record alone names an intermediate CA. When it cannot be read for the
// list of keys, no deletion begins, and none that committed is finished.
func TestDeleteTenant_InventoryReadFails(t *testing.T) {
	ctx := platformCtx()
	errUnread := errors.New("tenant store down")
	for name, deleter := range tenantDeleters {
		for _, gone := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/gone=%t", name, gone), func(t *testing.T) {
				f := newInspectionFixture(t)
				svc, tenants, left := f.issuingHoldings(t)
				if gone {
					require.NoError(t, tenants.fakeTenantServicer.DeleteTenant(ctx, inspectedTenant))
				}
				records := svc.tenantDAO
				// The first read is that of the hold, or of the record left.
				svc.tenantDAO = &nthGetFails{GenericDAO: records, n: 2, err: errUnread}
				require.ErrorIs(t, deleter(svc, tenants)(ctx, inspectedTenant), errUnread)
				svc.tenantDAO = records

				roles, keys := left()
				assert.Equal(t, []int{1, 2}, []int{roles, keys})
				assert.Empty(t, tenantRecord(t, svc, inspectedTenant).InspectionHolds)
				if !gone {
					assert.Contains(t, tenants.tenants, inspectedTenant)
				}

				require.NoError(t, deleter(svc, tenants)(ctx, inspectedTenant))
				roles, keys = left()
				assert.Equal(t, []int{0, 0}, []int{roles, keys})
			})
		}
	}
}

// A creation under the ID of a tenant whose deletion was cut off before its
// release removes the roles and CA keys that only the record left names, or
// makes no tenant.
func TestCreateTenant_ReleasesInterruptedDeletion(t *testing.T) {
	ctx := platformCtx()
	errUnread := errors.New("tenant store down")
	f := newInspectionFixture(t)
	svc, tenants, left := f.issuingHoldings(t)
	require.NoError(t, tenants.fakeTenantServicer.DeleteTenant(ctx, inspectedTenant))
	create := func() error {
		_, err := svc.CreateTenant(ctx, inspectedTenantRequest())
		return err
	}

	records := svc.tenantDAO
	svc.tenantDAO = &nthGetFails{GenericDAO: records, n: 2, err: errUnread}
	require.ErrorIs(t, create(), errUnread)
	svc.tenantDAO = records
	assert.NotContains(t, tenants.tenants, inspectedTenant)
	roles, keys := left()
	assert.Equal(t, []int{1, 2}, []int{roles, keys})

	tenants.afterCreate = func() {
		roles, keys := left()
		assert.Equal(t, []int{0, 0}, []int{roles, keys}, "released before the tenant is made")
	}
	require.NoError(t, create())
	assert.Empty(t, tenantRecord(t, svc, inspectedTenant).IntermediateCAs)
}

// A deletion that begins between a tenant's creation in go-qrdb and the
// writing of its record keeps its hold.
func TestCreateTenant_KeepsHoldOfDeletion(t *testing.T) {
	ctx := platformCtx()
	f := newInspectionFixture(t)
	svc, other := f.replica(t), f.replica(t)
	tenants := &hookedTenants{fakeTenantServicer: newFakeTenantServicer()}
	svc.SetTenantService(tenants)
	other.SetTenantService(unlockedTenants{tenants})
	var abort func(context.Context)
	tenants.afterCreate = func() {
		var err error
		_, abort, err = other.BeginTenantDeletion(ctx, inspectedTenant)
		assert.NoError(t, err)
	}
	createInspectedTenant(t, svc)
	record := tenantRecord(t, svc, inspectedTenant)
	assert.Len(t, record.InspectionHolds, 1)
	assert.Equal(t, "Inspected", record.Name)
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, ErrTenantDeleted)

	require.NotNil(t, abort)
	abort(ctx)
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)
}

// What an earlier tenant left is removed before a creation only, and only when
// the tenant service says that no tenant has the ID.
func TestPrepareTenantCreation_NeedsAnAbsentTenant(t *testing.T) {
	ctx := platformCtx()
	f := newInspectionFixture(t)
	live, _ := f.liveTenant(t)
	accounts, err := f.factory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, accounts.Save(ctx, &entities.ACMEAccount{ID: 607, TenantID: inspectedTenant, Key: "new"}))

	err = live.PrepareTenantCreation(ctx, inspectedTenant)
	require.ErrorIs(t, err, ErrTenantAlreadyExists)
	require.ErrorIs(t, err, qrdbsdk.ErrTenantExists)

	unwired := f.replica(t)
	unwired.SetTenantService(nil)
	require.ErrorIs(t, unwired.PrepareTenantCreation(ctx, inspectedTenant), ErrTenantServiceUnavailable)
	require.NoError(t, unwired.CreateTenantRecord(ctx, inspectedTenant, "Inspected", nil))
	assert.Equal(t, 1, countAll(t, accounts), "writing the record removes nothing")
}

// unplacedRecord rewrites the record as a server did that did not name itself.
func unplacedRecord(t *testing.T, svc *TenantAwareAdminService, change func(*entities.TenantInspectionCA)) {
	t.Helper()
	_, err := svc.updateTenantRecord(context.Background(), inspectedTenant, nil, func(tenant *entities.Tenant) error {
		tenant.InspectionCA.KeyBackend = "software"
		if change != nil {
			change(tenant.InspectionCA)
		}
		return nil
	})
	require.NoError(t, err)
}

// A record that does not name the server holding the key gets that name while
// the key is there, so that a destruction stopped after the key's deletion can
// still be finished: for an authority in use, and for one whose creator
// stopped.
func TestInspectionCA_RecordWithoutServer(t *testing.T) {
	for name, createdBy := range map[string]func(){"in use": nil, "creator stopped": runtime.Goexit} {
		t.Run(name, func(t *testing.T) {
			ctx := callerCtx(inspectedTenant)
			f := newInspectionFixture(t)
			creator := f.replica(t)
			creator.SetTenantCAKeys(&faultyKeys{Service: f.keys, afterCreate: createdBy})
			stopped := make(chan struct{})
			go func() {
				defer close(stopped)
				_, _ = creator.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			}()
			<-stopped
			require.Equal(t, 1, f.keyCount(t))
			unplacedRecord(t, creator, nil)

			svc := f.replica(t)
			dao := svc.tenantDAO
			svc.SetTenantCAKeys(&interruptedKeys{Service: f.keys, deleted: func() {
				svc.tenantDAO = unwritableTenantDAO{dao}
			}})
			require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), errRecordUnwritable)
			require.Zero(t, f.keyCount(t))
			fresh := f.replica(t)
			assert.Equal(t, "software@here", tenantRecord(t, fresh, inspectedTenant).InspectionCA.KeyBackend)

			require.NoError(t, fresh.DestroyInspectionCA(ctx, inspectedTenant))
			assert.Nil(t, tenantRecord(t, fresh, inspectedTenant).InspectionCA)
		})
	}
}

// The name of a server is not stored for a key that is not the recorded one,
// and that key stays.
func TestInspectionCA_RecordWithoutServerOtherKey(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	elsewhere, err := newInspectionFixture(t).replica(t).CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)
	for name, change := range map[string]func(*entities.TenantInspectionCA){
		"algorithm":   func(ca *entities.TenantInspectionCA) { ca.KeyAlgorithm = "RSA-3072" },
		"certificate": func(ca *entities.TenantInspectionCA) { ca.CertificatePEM = elsewhere.CertificatePEM },
		"no PEM":      func(ca *entities.TenantInspectionCA) { ca.CertificatePEM = "x" },
		"unreadable certificate": func(ca *entities.TenantInspectionCA) {
			ca.CertificatePEM = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInspectionFixture(t)
			svc := f.replica(t)
			_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
			require.NoError(t, err)
			unplacedRecord(t, svc, change)
			require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), kms.ErrKeyBackendChanged)
			assert.Equal(t, 1, f.keyCount(t))
			assert.Equal(t, "software", tenantRecord(t, svc, inspectedTenant).InspectionCA.KeyBackend)
		})
	}
}

// A server that cannot name itself makes no authority: nobody could tell later
// whether the key is gone.
func TestInspectionCA_ServerWithoutName(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	svc := f.replica(t)
	svc.SetTenantCAKeys(keysOver(f.base))
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, ErrInspectionKeyServerUnknown)
	assert.Zero(t, f.keyCount(t))
	_, err = svc.GetInspectionCA(ctx, inspectedTenant)
	require.ErrorIs(t, err, ErrInspectionCANotFound)
}

// lateKeys runs afterHeld between the answer of HeldKey and its return.
type lateKeys struct {
	*backendkms.Service
	afterHeld func()
}

func (k lateKeys) HeldKey(ctx context.Context, tenantID, caID string) (kms.HeldKey, error) {
	held, err := k.Service.HeldKey(ctx, tenantID, caID)
	k.afterHeld()
	return held, err
}

// A key made between a destroy's look for it and the destroy's end, by a
// creator that then stops, is left for the next destroy to find.
func TestInspectionCA_KeyMadeAfterLookup(t *testing.T) {
	ctx := callerCtx(inspectedTenant)
	f := newInspectionFixture(t)
	creator, destroyer := f.replica(t), f.replica(t)
	reserved, goOn, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	creator.SetTenantCAKeys(&faultyKeys{
		Service:      f.keys,
		beforeCreate: func() { close(reserved); <-goOn },
		afterCreate:  runtime.Goexit,
	})
	go func() {
		defer close(stopped)
		_, _ = creator.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	}()
	<-reserved
	destroyer.SetTenantCAKeys(lateKeys{Service: f.keys, afterHeld: func() { close(goOn); <-stopped }})
	require.ErrorIs(t, destroyer.DestroyInspectionCA(ctx, inspectedTenant), ErrInspectionCAStillCreating)
	require.Equal(t, 1, f.keyCount(t), "the key is the evidence that its creator is done")

	require.NoError(t, f.replica(t).DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
}
