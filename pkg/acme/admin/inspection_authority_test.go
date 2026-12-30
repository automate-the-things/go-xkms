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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/internal/keyslot"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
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
	// beforeCreate runs right before the key is made, afterCreate right after.
	beforeCreate, afterCreate func()
	signs                     atomic.Int32
}

func (k *faultyKeys) CreateNonExportableCAKey(ctx context.Context, tenantID, caID, backend, algorithm string) (crypto.Signer, error) {
	if k.beforeCreate != nil {
		k.beforeCreate()
	}
	signer, err := k.Service.CreateNonExportableCAKey(ctx, tenantID, caID, backend, algorithm)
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

func (k *faultyKeys) DeleteNonExportableCAKey(ctx context.Context, tenantID, caID, backend, algorithm string) error {
	if k.deleteErr != nil {
		return k.deleteErr
	}
	return k.Service.DeleteNonExportableCAKey(ctx, tenantID, caID, backend, algorithm)
}

func (k *faultyKeys) DeleteCA(ctx context.Context, tenantID, caID string) error {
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
	_, err := svc.CreateInspectionCA(cancelled, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errCertStoreDown)
	assert.Zero(t, f.keyCount(t))
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)

	// A key that cannot be deleted stays named, and a destroy removes it.
	keys.afterCreate, keys.deleteErr = nil, errDeleteDown
	_, err = svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, errCertStoreDown)
	require.ErrorIs(t, err, errDeleteDown)
	left, err := svc.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, entities.CAStatusCreating, left.Status)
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
	assert.Nil(t, tenantRecord(t, svc, inspectedTenant).InspectionCA)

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
			_, algorithm, err := chooseInspectionKey(context.Background(), backendkms.NewForBackend(base), policyPermit(nil, tc.tenant), inspectedTenant, "x")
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
	inventory := svc.tenantCAKeyInventory(ctx, inspectedTenant)
	assert.Contains(t, inventory, made.ID)
	svc.releaseTenantCAKeys(ctx, inspectedTenant, inventory)
	assert.Zero(t, f.keyCount(t))
}

// namedBackend is a key backend with the name it is configured under, as the
// server hands it out.
type namedBackend struct {
	xkms.Backend
	name string
}

func (b namedBackend) NamedKeyBackend() (string, xkms.Backend) { return b.name, b.Backend }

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
// can make no key any more.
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
			assert.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant))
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

	require.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant))
	assert.Zero(t, f.keyCount(t))
	_, err = other.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err, "the entry stays while the creator may still make the key")

	expireCreation(t, other, inspectedTenant)
	require.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant))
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
	keys.afterCreate = func() {
		expireCreation(t, other, inspectedTenant)
		assert.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant))
		// The backend makes the key once more, after the entry is gone.
		_, err := f.keys.CreateNonExportableCAKey(ctx, inspectedTenant, "inspection-late", "software", "")
		assert.NoError(t, err)
	}
	svc.SetTenantCAKeys(keys)
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, ErrInspectionCAInterrupted)
	require.ErrorIs(t, err, errDeleteDown)
	left, err := svc.GetInspectionCA(ctx, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, entities.CAStatusRevoked, left.Status)
	require.NoError(t, other.DestroyInspectionCA(ctx, inspectedTenant), "one destroy finishes: the creator is done")
	_, err = svc.GetInspectionCA(ctx, inspectedTenant)
	require.ErrorIs(t, err, ErrInspectionCANotFound)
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
	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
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
// commits.
type hookedTenants struct {
	*fakeTenantServicer
	beforeDelete func()
}

func (h *hookedTenants) DeleteTenant(ctx context.Context, tenantID string) error {
	if h.beforeDelete != nil {
		h.beforeDelete()
	}
	return h.fakeTenantServicer.DeleteTenant(ctx, tenantID)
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
			require.ErrorIs(t, svc.CreateTenantRecord(ctx, inspectedTenant, "Again", nil), errDeleteDown)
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
				assert.ErrorIs(t, deleteTenant(ctx, inspectedTenant), errInspectionCAStillCreating)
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

func TestUnexpiredInspectionCAs(t *testing.T) {
	now := time.Now()
	live := &entities.TenantInspectionCA{ID: "live", NotAfter: now.Add(time.Hour)}
	expired := &entities.TenantInspectionCA{ID: "expired", NotAfter: now.Add(-time.Hour)}
	assert.Equal(t, []*entities.TenantInspectionCA{live}, unexpiredInspectionCAs([]*entities.TenantInspectionCA{expired, nil, live}, now))
}
