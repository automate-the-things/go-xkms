// Copyright (c) 2026 Automate The Things, LLC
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

//go:build codec_json && kubernetes

package admin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

const kubeTenant = "tenant-kube"

func kubeReq(cluster string) KubernetesClusterCAsRequest {
	return KubernetesClusterCAsRequest{ClusterName: cluster}
}

// kubeRoot gives tenant a root CA of its own.
func kubeRoot(t *testing.T, svc *TenantAwareAdminService, tenant string) {
	t.Helper()
	_, err := svc.CreateTenantRootCA(context.Background(), tenant, CreateTenantRootCARequest{CommonName: tenant + " Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
}

func kubeCert(t *testing.T, info *KubernetesCAInfo) *x509.Certificate {
	t.Helper()
	require.NotNil(t, info)
	cert, err := parsePEMCertificate(info.CertificatePEM)
	require.NoError(t, err)
	return cert
}

// changeKubeRecord edits the stored tenant record behind the service's back.
func changeKubeRecord(t *testing.T, svc *TenantAwareAdminService, tenant string, change func(*entities.Tenant)) {
	t.Helper()
	_, err := svc.updateTenantRecord(context.Background(), tenant, nil, func(record *entities.Tenant) error {
		change(record)
		return nil
	})
	require.NoError(t, err)
}

func requireActiveIssuer(t *testing.T, svc *TenantAwareAdminService, tenant string, issuer *x509.Certificate, want bool) {
	t.Helper()
	record, err := svc.kubernetesIssuer(context.Background(), tenant, issuer)
	require.NoError(t, err)
	assert.Equal(t, want, record.Active)
}

func TestClusterCA_CreateReadDelete(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keysBefore := f.keyCount(t)

	made, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	assert.Equal(t, keysBefore+2, f.keyCount(t))
	root, err := parsePEMCertificate(tenantRecord(t, svc, kubeTenant).RootCA.CertificatePEM)
	require.NoError(t, err)
	for info, want := range map[*KubernetesCAInfo]struct{ purpose, name, policy string }{
		made.ClusterCA:    {entities.CAPurposeKubernetesCluster, "prod cluster CA", "1.3.6.1.4.1.29377.101.27.1"},
		made.FrontProxyCA: {entities.CAPurposeKubernetesFrontProxy, "prod front-proxy CA", "1.3.6.1.4.1.29377.101.27.2"},
	} {
		cert := kubeCert(t, info)
		assert.Equal(t, want.purpose, info.Purpose)
		assert.Equal(t, entities.CAStatusActive, info.Status)
		assert.Equal(t, "ECDSA-P-256", info.KeyAlgorithm)
		assert.Equal(t, cert.SerialNumber.String(), info.SerialNumber)
		assert.Equal(t, want.name, cert.Subject.CommonName)
		assert.Equal(t, []string{kubeTenant}, cert.Subject.OrganizationalUnit)
		assert.True(t, cert.IsCA)
		assert.True(t, cert.MaxPathLenZero, "a cluster's CA has no CA below it")
		require.NoError(t, cert.CheckSignatureFrom(root), "issued by the tenant's own root")
		assert.True(t, slices.ContainsFunc(cert.Policies, func(p x509.OID) bool { return p.String() == want.policy }), "role policy %s in %v", want.policy, cert.Policies)
		assert.WithinDuration(t, time.Now().AddDate(5, 0, 0), cert.NotAfter, 48*time.Hour)
		signer, err := f.keys.CASigner(ctx, kubeTenant, info.ID)
		require.NoError(t, err)
		assertSignsFor(t, signer, cert)
		requireActiveIssuer(t, svc, kubeTenant, cert, true)
	}

	// Another replica reads the same CAs and refuses a second set.
	other := f.replica(t)
	read, err := other.GetKubernetesClusterCAs(ctx, kubeTenant, "prod")
	require.NoError(t, err)
	assert.Equal(t, made.ClusterCA.CertificatePEM, read.ClusterCA.CertificatePEM)
	assert.Equal(t, made.FrontProxyCA.CertificatePEM, read.FrontProxyCA.CertificatePEM)
	assert.Empty(t, read.Previous)
	_, err = other.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, ErrKubernetesClusterExists)
	assert.True(t, IsAlreadyExistsError(err))

	require.NoError(t, other.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"))
	assert.Equal(t, keysBefore, f.keyCount(t))
	_, err = svc.GetKubernetesClusterCAs(ctx, kubeTenant, "prod")
	require.ErrorIs(t, err, ErrKubernetesClusterNotFound)
	assert.True(t, IsNotFoundError(err))
	require.ErrorIs(t, svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"), ErrKubernetesClusterNotFound)
	requireActiveIssuer(t, svc, kubeTenant, kubeCert(t, made.ClusterCA), false)
	kept := tenantRecord(t, svc, kubeTenant).IntermediateCAs
	require.Len(t, kept, 2, "the revoked CAs stay on record until they expire")
	for _, ica := range kept {
		assert.Equal(t, entities.CAStatusRevoked, ica.Status)
		assert.Empty(t, ica.KeyID)
	}

	// The name is free again, for new keys.
	again, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	assert.NotEqual(t, made.ClusterCA.ID, again.ClusterCA.ID)
	assert.NotEqual(t, kubeCert(t, made.ClusterCA).RawSubjectPublicKeyInfo, kubeCert(t, again.ClusterCA).RawSubjectPublicKeyInfo)
}

func TestClusterCA_NeedsTenantRoot(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)

	refused := func(why string) {
		t.Helper()
		keys := f.keyCount(t)
		_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
		require.ErrorIs(t, err, ErrTenantRootCANotFound, why)
		assert.Equal(t, keys, f.keyCount(t), why)
		_, err = svc.GetKubernetesClusterCAs(ctx, kubeTenant, "prod")
		require.ErrorIs(t, err, ErrKubernetesClusterNotFound, why)
	}
	refused("no tenant record")
	_, err := svc.caInventoryRecord(ctx, kubeTenant)
	require.NoError(t, err)
	refused("no root CA")

	kubeRoot(t, svc, kubeTenant)
	changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) { tenant.RootCA.Status = entities.CAStatusRevoked })
	refused("revoked root CA")
	changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) { tenant.RootCA.Status = entities.CAStatusActive })
	_, err = svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)

	require.NoError(t, f.keys.DeleteCA(ctx, kubeTenant, kms.TenantRootCAID))
	_, err = svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("staging"))
	require.ErrorIs(t, err, ErrTenantRootCANotFound, "root CA without a key")
}

// The pair is issued by the root the tenant's record names: one the backend
// holds in its place issues nothing, and one replaced while the pair is made
// leaves the former pair active.
func TestClusterCA_NeedsTheRecordedRoot(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	kubeRoot(t, svc, boundTenantB)
	made, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	keysBefore := f.keyCount(t)
	own := tenantRecord(t, svc, kubeTenant).RootCA.CertificatePEM
	replaced := tenantRecord(t, svc, boundTenantB).RootCA.CertificatePEM
	recordRoot := func(certPEM string) {
		changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) { tenant.RootCA.CertificatePEM = certPEM })
	}
	requireRefused := func(why string) {
		t.Helper()
		_, err := svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
		require.ErrorIs(t, err, ErrTenantRootCANotFound, why)
		read, err := svc.GetKubernetesClusterCAs(ctx, kubeTenant, "prod")
		require.NoError(t, err, why)
		assert.Equal(t, made.ClusterCA.ID, read.ClusterCA.ID, why)
		assert.Equal(t, made.FrontProxyCA.ID, read.FrontProxyCA.ID, why)
		assert.Empty(t, read.Previous, why)
		assert.Equal(t, keysBefore, f.keyCount(t), why)
	}

	recordRoot(replaced)
	requireRefused("replaced before the rotation")

	for why, during := range map[string]func(){
		"replaced during the rotation": func() { recordRoot(replaced) },
		"revoked during the rotation": func() {
			changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) { tenant.RootCA.Status = entities.CAStatusRevoked })
		},
	} {
		changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) {
			tenant.RootCA.CertificatePEM, tenant.RootCA.Status = own, entities.CAStatusActive
		})
		svc.SetTenantCAKeys(&faultyClusterKeys{TenantCAKeys: f.keys, beforeStore: during})
		requireRefused(why)
	}
}

func TestClusterCA_NeverDefaultIssuer(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	made, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	// A record that names the cluster CA as the default is not believed.
	changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) { tenant.DefaultIntermediateCAID = made.ClusterCA.ID })

	for name, svc := range map[string]*TenantAwareAdminService{"same process": svc, "restarted": f.replica(t)} {
		t.Run(name, func(t *testing.T) {
			_, cert, err := svc.GetTenantSigningCA(ctx, kubeTenant)
			if err == nil {
				assert.False(t, cert.Equal(kubeCert(t, made.ClusterCA)) || cert.Equal(kubeCert(t, made.FrontProxyCA)), "the default issuer is %s", cert.Subject.CommonName)
			}
			for _, info := range []*KubernetesCAInfo{made.ClusterCA, made.FrontProxyCA} {
				require.Error(t, svc.SetTenantDefaultIntermediateCA(ctx, kubeTenant, info.ID))
			}
			status, err := svc.GetTenantCAStatus(ctx, kubeTenant)
			require.NoError(t, err)
			assert.Empty(t, status.IntermediateCAs)
		})
	}

	// Neither purpose can be asked for as an ordinary intermediate, which
	// could be made the default and would carry no role.
	for _, purpose := range []string{entities.CAPurposeKubernetesCluster, entities.CAPurposeKubernetesFrontProxy} {
		_, err := svc.CreateTenantIntermediateCA(ctx, kubeTenant, CreateTenantIntermediateCARequest{
			CommonName: "x", ParentType: "tenant", KeyAlgorithm: "ECDSA", Purpose: purpose, SetAsDefault: true,
		})
		require.ErrorContains(t, err, "cluster CA operations only")
	}
}

// signKubeClient issues a kubernetes-client certificate for alice under the
// cluster CA info of tenant.
func signKubeClient(t *testing.T, f *inspectionFixture, authority ca.TCGCA, tenant string, info *KubernetesCAInfo) (*x509.Certificate, error) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{}}, key)
	require.NoError(t, err)
	subject, err := ca.KubernetesClientSubject("alice", []string{"dev"}, tenant)
	require.NoError(t, err)
	signer, err := f.keys.CASigner(context.Background(), tenant, info.ID)
	require.NoError(t, err)
	return authority.SignCSR(context.Background(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), &ca.SignOptions{
		TenantID: tenant, Signer: signer, IssuerCert: kubeCert(t, info),
		Profile: ca.ProfileNameKubernetesClient, RawSubject: subject,
	})
}

// clusterAccepts verifies cert as a cluster whose --client-ca-file is
// trusted does.
func clusterAccepts(t *testing.T, trusted *KubernetesCAInfo, cert *x509.Certificate) error {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(kubeCert(t, trusted))
	_, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

func TestClusterCA_TwoClustersTwoKeys(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	authority, _, cleanup := createTestInfrastructure(t)
	defer cleanup()

	prod, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	staging, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("staging"))
	require.NoError(t, err)

	keys := map[string]bool{}
	for _, info := range []*KubernetesCAInfo{prod.ClusterCA, prod.FrontProxyCA, staging.ClusterCA, staging.FrontProxyCA} {
		keys[string(kubeCert(t, info).RawSubjectPublicKeyInfo)] = true
	}
	assert.Len(t, keys, 4, "every CA of every cluster has a key of its own")

	_, err = signKubeClient(t, f, authority, kubeTenant, prod.ClusterCA)
	require.ErrorIs(t, err, ca.ErrKubernetesIssuer, "no tenant records are served yet")
	svc.ServeKubernetesIssuers(authority)

	prodCert, err := signKubeClient(t, f, authority, kubeTenant, prod.ClusterCA)
	require.NoError(t, err)
	stagingCert, err := signKubeClient(t, f, authority, kubeTenant, staging.ClusterCA)
	require.NoError(t, err)
	require.NoError(t, clusterAccepts(t, prod.ClusterCA, prodCert))
	require.NoError(t, clusterAccepts(t, staging.ClusterCA, stagingCert))
	require.Error(t, clusterAccepts(t, prod.ClusterCA, stagingCert))
	require.Error(t, clusterAccepts(t, staging.ClusterCA, prodCert))
	require.Error(t, clusterAccepts(t, prod.FrontProxyCA, prodCert))

	// Deleting one cluster's CAs leaves the other's issuing.
	signer, err := f.keys.CASigner(ctx, kubeTenant, prod.ClusterCA.ID)
	require.NoError(t, err)
	require.NoError(t, svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"))
	_, err = signer.Sign(rand.Reader, make([]byte, 32), nil)
	require.Error(t, err)
	_, err = signKubeClient(t, f, authority, kubeTenant, staging.ClusterCA)
	require.NoError(t, err)
}

func TestClusterCA_OtherTenantNotFound(t *testing.T) {
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, boundTenantA)
	kubeRoot(t, svc, boundTenantB)
	made, err := svc.CreateKubernetesClusterCAs(callerCtx(boundTenantB), boundTenantB, kubeReq("prod"))
	require.NoError(t, err)
	keys := f.keyCount(t)

	ctx := callerCtx(boundTenantA)
	_, err = svc.GetKubernetesClusterCAs(ctx, boundTenantB, "prod")
	requireTenantRefusal(t, err, "get")
	_, err = svc.CreateKubernetesClusterCAs(ctx, boundTenantB, kubeReq("new"))
	requireTenantRefusal(t, err, "create")
	_, err = svc.RotateKubernetesClusterCAs(ctx, boundTenantB, kubeReq("prod"))
	requireTenantRefusal(t, err, "rotate")
	requireTenantRefusal(t, svc.DeleteKubernetesClusterCAs(ctx, boundTenantB, "prod"), "delete")

	// Tenant A has no cluster of that name, and is told no more than that.
	_, err = svc.GetKubernetesClusterCAs(ctx, boundTenantA, "prod")
	require.ErrorIs(t, err, ErrKubernetesClusterNotFound)
	_, err = svc.RotateKubernetesClusterCAs(ctx, boundTenantA, kubeReq("prod"))
	require.ErrorIs(t, err, ErrKubernetesClusterNotFound)
	require.ErrorIs(t, svc.DeleteKubernetesClusterCAs(ctx, boundTenantA, "prod"), ErrKubernetesClusterNotFound)

	assert.Equal(t, keys, f.keyCount(t))
	requireActiveIssuer(t, svc, boundTenantB, kubeCert(t, made.ClusterCA), true)
	requireActiveIssuer(t, svc, boundTenantA, kubeCert(t, made.ClusterCA), false)
}

func TestClusterCA_InputRefused(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keys := f.keyCount(t)
	for _, name := range []string{"", "Prod", "prod_1", "-prod", "prod-", "a/b", "a.b", "prod\x00", "prød", strings.Repeat("a", maxKubernetesClusterNameLen+1)} {
		_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq(name))
		require.ErrorContains(t, err, "cluster_name", "create %q", name)
		_, err = svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq(name))
		require.ErrorContains(t, err, "cluster_name", "rotate %q", name)
		_, err = svc.GetKubernetesClusterCAs(ctx, kubeTenant, name)
		require.ErrorContains(t, err, "cluster_name", "get %q", name)
		require.ErrorContains(t, svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, name), "cluster_name", "delete %q", name)
	}
	for _, years := range []int{-1, maxKubernetesCAValidityYears + 1} {
		_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, KubernetesClusterCAsRequest{ClusterName: "prod", ValidityYears: years})
		require.ErrorContains(t, err, "validity_years")
	}
	_, err := svc.CreateKubernetesClusterCAs(ctx, "", kubeReq("prod"))
	require.ErrorContains(t, err, "tenant_id")
	assert.Equal(t, keys, f.keyCount(t))
	assert.Empty(t, tenantRecord(t, svc, kubeTenant).IntermediateCAs)

	svc.SetIssuerSignaturePolicy(nil)
	_, err = svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, ErrIssuerPolicyNotConfigured)
	svc.SetTenantCAKeys(nil)
	_, err = svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, ErrTenantCAKeysNotConfigured)
	require.ErrorIs(t, svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"), ErrTenantCAKeysNotConfigured)
}

func TestClusterCA_LongestNameAndRootLifetime(t *testing.T) {
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	name := strings.Repeat("a", maxKubernetesClusterNameLen)
	made, err := svc.CreateKubernetesClusterCAs(context.Background(), kubeTenant, KubernetesClusterCAsRequest{ClusterName: name, ValidityYears: maxKubernetesCAValidityYears})
	require.NoError(t, err)
	assert.Len(t, made.FrontProxyCA.CommonName, 64)
	root := tenantRecord(t, svc, kubeTenant).RootCA
	assert.True(t, made.ClusterCA.NotAfter.Equal(root.NotAfter), "no CA outlives the tenant's root: %s, root %s", made.ClusterCA.NotAfter, root.NotAfter)
}

func TestClusterCA_Rotate(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keys := f.keyCount(t)
	_, err := svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, ErrKubernetesClusterNotFound)

	first, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	second, err := f.replica(t).RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	assert.NotEqual(t, first.ClusterCA.ID, second.ClusterCA.ID)
	assert.NotEqual(t, first.FrontProxyCA.ID, second.FrontProxyCA.ID)
	require.Len(t, second.Previous, 2)
	assert.Equal(t, first.ClusterCA.CertificatePEM, second.Previous[0].CertificatePEM)
	assert.Equal(t, entities.CAStatusPendingRotation, second.Previous[0].Status)
	assert.Equal(t, keys+2, f.keyCount(t), "the replaced keys are gone")
	requireActiveIssuer(t, svc, kubeTenant, kubeCert(t, first.ClusterCA), false)
	requireActiveIssuer(t, svc, kubeTenant, kubeCert(t, second.ClusterCA), true)

	// An expired predecessor is trusted by nobody: it leaves the record.
	changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) {
		for _, ica := range tenant.IntermediateCAs {
			if ica.ID == first.ClusterCA.ID {
				ica.NotAfter = time.Now().Add(-time.Hour)
			}
		}
	})
	read, err := svc.GetKubernetesClusterCAs(ctx, kubeTenant, "prod")
	require.NoError(t, err)
	assert.Len(t, read.Previous, 1)
	third, err := svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	assert.Len(t, third.Previous, 3)
	assert.Len(t, tenantRecord(t, svc, kubeTenant).IntermediateCAs, 5)

	require.NoError(t, svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"))
	assert.Equal(t, keys, f.keyCount(t))
	_, err = svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, ErrKubernetesClusterNotFound)
}

// faultyClusterKeys fails the operations its fields name.
type faultyClusterKeys struct {
	kms.TenantCAKeys
	// beforeStore runs right before a certificate is stored.
	beforeStore         func()
	storeErr, deleteErr error
}

func (k *faultyClusterKeys) StoreCACertificate(ctx context.Context, tenantID, caID string, cert *x509.Certificate) error {
	if k.beforeStore != nil {
		k.beforeStore()
	}
	if k.storeErr != nil {
		return k.storeErr
	}
	return k.TenantCAKeys.StoreCACertificate(ctx, tenantID, caID, cert)
}

func (k *faultyClusterKeys) DeleteCA(ctx context.Context, tenantID, caID string) error {
	if k.deleteErr != nil {
		return k.deleteErr
	}
	return k.TenantCAKeys.DeleteCA(ctx, tenantID, caID)
}

func TestClusterCA_FailureLeavesNothing(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keysBefore := f.keyCount(t)
	keys := &faultyClusterKeys{TenantCAKeys: f.keys, storeErr: errCertStoreDown}
	svc.SetTenantCAKeys(keys)

	// The request is cancelled too: the clean-up still runs.
	cancelled, cancel := context.WithCancel(ctx)
	keys.beforeStore = cancel
	_, err := svc.CreateKubernetesClusterCAs(cancelled, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, errCertStoreDown)
	assert.Equal(t, keysBefore, f.keyCount(t))
	assert.Empty(t, tenantRecord(t, svc, kubeTenant).IntermediateCAs)

	// Keys that cannot be deleted stay named, and a deletion removes them.
	keys.beforeStore, keys.deleteErr = nil, errDeleteDown
	_, err = svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, errCertStoreDown)
	require.ErrorIs(t, err, errDeleteDown)
	_, err = svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, ErrKubernetesClusterExists)
	require.ErrorIs(t, svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"), errDeleteDown)
	keys.deleteErr = nil
	require.NoError(t, svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"))
	assert.Equal(t, keysBefore, f.keyCount(t))
	assert.Empty(t, tenantRecord(t, svc, kubeTenant).IntermediateCAs)

	// A key the crypto policies refuse is not kept.
	keys.storeErr = nil
	errPolicy := errors.New("policy refuses")
	svc.SetIssuerSignaturePolicy(func(context.Context, string, *x509.Certificate) error { return errPolicy })
	_, err = svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, errPolicy)
	assert.Equal(t, keysBefore, f.keyCount(t))
}

func TestClusterCA_FailedRotationKeepsTheOldCAs(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	made, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	count := f.keyCount(t)
	keys := &faultyClusterKeys{TenantCAKeys: f.keys, storeErr: errCertStoreDown}
	svc.SetTenantCAKeys(keys)
	_, err = svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, errCertStoreDown)
	read, err := svc.GetKubernetesClusterCAs(ctx, kubeTenant, "prod")
	require.NoError(t, err)
	assert.Equal(t, made.ClusterCA.ID, read.ClusterCA.ID)
	assert.Empty(t, read.Previous)
	assert.Equal(t, count, f.keyCount(t))
	requireActiveIssuer(t, svc, kubeTenant, kubeCert(t, made.ClusterCA), true)

	// A replaced key that cannot be deleted does not fail the rotation, but
	// issues nothing, and the next rotation deletes it.
	keys.storeErr, keys.deleteErr = nil, errDeleteDown
	_, err = svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	assert.Equal(t, count+2, f.keyCount(t))
	requireActiveIssuer(t, svc, kubeTenant, kubeCert(t, made.ClusterCA), false)
	keys.deleteErr = nil
	_, err = svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	assert.Equal(t, count, f.keyCount(t))
}

// lostAnswerTenantDAO stores the first write of an active Kubernetes CA that
// lost has not seen, and reports a failure for it.
type lostAnswerTenantDAO struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
	err  error
	lost bool
}

func (d *lostAnswerTenantDAO) CompareAndSwap(ctx context.Context, expected, next *entities.Tenant) (bool, error) {
	active := func(tenant *entities.Tenant) (ids []string) {
		for _, ica := range tenant.IntermediateCAs {
			if ica.Status == entities.CAStatusActive {
				ids = append(ids, ica.ID)
			}
		}
		return ids
	}
	swapped, err := d.GenericDAO.CompareAndSwap(ctx, expected, next)
	if err == nil && swapped && !d.lost && !slices.Equal(active(expected), active(next)) {
		d.lost = true
		return false, d.err
	}
	return swapped, err
}

// An activation that was stored is a success although the store's answer was
// lost: the caller gets the pair, and the replaced keys are deleted.
func TestClusterCA_ActivationAnswerLost(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keysBefore := f.keyCount(t)
	dao, errAnswerLost := svc.tenantDAO, errors.New("the store's answer was lost")

	var previous []*KubernetesCAInfo
	for op, run := range map[string]func(context.Context, string, KubernetesClusterCAsRequest) (*KubernetesClusterCAs, error){
		"create": svc.CreateKubernetesClusterCAs,
		"rotate": svc.RotateKubernetesClusterCAs,
	} {
		cluster := "lost-" + op
		if op == "rotate" {
			svc.tenantDAO = dao
			first, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq(cluster))
			require.NoError(t, err)
			previous = []*KubernetesCAInfo{first.ClusterCA, first.FrontProxyCA}
		}
		failing := &lostAnswerTenantDAO{GenericDAO: dao, err: errAnswerLost}
		svc.tenantDAO = failing
		made, err := run(ctx, kubeTenant, kubeReq(cluster))
		require.NoError(t, err, op)
		require.True(t, failing.lost, op)
		require.NotNil(t, made.ClusterCA, op)
		require.NotNil(t, made.FrontProxyCA, op)
		read, err := f.replica(t).GetKubernetesClusterCAs(ctx, kubeTenant, cluster)
		require.NoError(t, err, op)
		assert.Equal(t, read.ClusterCA.CertificatePEM, made.ClusterCA.CertificatePEM, op)
		assert.Equal(t, read.FrontProxyCA.CertificatePEM, made.FrontProxyCA.CertificatePEM, op)
		assert.Equal(t, entities.CAStatusActive, made.ClusterCA.Status, op)
		if op == "rotate" {
			require.Len(t, made.Previous, 2)
			assert.NotEqual(t, previous[0].ID, made.ClusterCA.ID)
		}
	}
	assert.Equal(t, keysBefore+4, f.keyCount(t), "two pairs, and no key of the replaced one")
}

// A deletion on another replica while the CAs are being made wins: the
// creation fails and leaves no key.
func TestClusterCA_DeletedWhileCreated(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc, other := f.replica(t), f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keysBefore := f.keyCount(t)
	var once sync.Once
	svc.SetTenantCAKeys(&faultyClusterKeys{TenantCAKeys: f.keys, beforeStore: func() {
		once.Do(func() { require.NoError(t, other.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod")) })
	}})
	_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, ErrKubernetesClusterInterrupted)
	assert.Equal(t, keysBefore, f.keyCount(t))
	assert.Empty(t, tenantRecord(t, svc, kubeTenant).IntermediateCAs)
}

// slowKeys calls create in the place of CreateCAKey.
type slowKeys struct {
	kms.TenantCAKeys
	create func(ctx context.Context, make func() (crypto.Signer, error)) (crypto.Signer, error)
}

func (k *slowKeys) CreateCAKey(ctx context.Context, tenantID, caID string, algo x509.PublicKeyAlgorithm) (crypto.Signer, error) {
	return k.create(ctx, func() (crypto.Signer, error) {
		return k.TenantCAKeys.CreateCAKey(context.WithoutCancel(ctx), tenantID, caID, algo)
	})
}

// A creator whose reservation another replica revokes and sweeps before the
// key is made, and which stops before it can clean up, leaves a key that the
// next deletion still finds.
func TestClusterCA_KeyMadeAfterItsReservationIsRevoked(t *testing.T) {
	for name, tc := range map[string]struct {
		before, revoke func(ctx context.Context, svc *TenantAwareAdminService) error
	}{
		"deletion": {
			revoke: func(ctx context.Context, svc *TenantAwareAdminService) error {
				return svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod")
			},
		},
		"rotation": {
			before: func(ctx context.Context, svc *TenantAwareAdminService) error {
				_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
				return err
			},
			revoke: func(ctx context.Context, svc *TenantAwareAdminService) error {
				_, err := svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
				return err
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newInspectionFixture(t)
			svc, other := f.replica(t), f.replica(t)
			kubeRoot(t, svc, kubeTenant)
			keysBefore := f.keyCount(t)
			start := svc.CreateKubernetesClusterCAs
			if tc.before != nil {
				require.NoError(t, tc.before(ctx, other))
				start = svc.RotateKubernetesClusterCAs
			}
			svc.SetTenantCAKeys(&slowKeys{TenantCAKeys: f.keys, create: func(_ context.Context, make func() (crypto.Signer, error)) (crypto.Signer, error) {
				require.NoError(t, tc.revoke(ctx, other))
				keysRevoked := f.keyCount(t)
				_, err := make()
				require.NoError(t, err)
				require.Equal(t, keysRevoked+1, f.keyCount(t))
				panic("the creator stops")
			}})
			assert.PanicsWithValue(t, "the creator stops", func() { _, _ = start(ctx, kubeTenant, kubeReq("prod")) })

			require.NoError(t, other.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"))
			assert.Equal(t, keysBefore, f.keyCount(t))

			// The name is free although the reservation is still held.
			_, err := other.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
			require.NoError(t, err)
			require.NoError(t, other.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"))
			assert.Equal(t, keysBefore, f.keyCount(t))

			// Once the hold is over the next deletion drops the entry.
			held := 0
			changeKubeRecord(t, other, kubeTenant, func(tenant *entities.Tenant) {
				for _, ica := range tenant.IntermediateCAs {
					if ica.SerialNumber == "" {
						assert.Equal(t, ica.CreatedAt.Add(kubernetesReservationHold), ica.NotAfter)
						ica.NotAfter = time.Now().Add(-time.Second)
						held++
					}
				}
			})
			assert.Equal(t, len(kubernetesCARoles), held)
			require.NoError(t, other.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"))
			require.ErrorIs(t, other.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"), ErrKubernetesClusterNotFound)
		})
	}
}

// The creator makes no key after the time a revoked reservation is sure to be
// held, nor after it was revoked.
func TestClusterCA_KeyCreationIsBounded(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc, other := f.replica(t), f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keysBefore := f.keyCount(t)
	calls := 0
	svc.SetTenantCAKeys(&slowKeys{TenantCAKeys: f.keys, create: func(ctx context.Context, make func() (crypto.Signer, error)) (crypto.Signer, error) {
		calls++
		deadline, ok := ctx.Deadline()
		assert.True(t, ok)
		assert.False(t, deadline.After(time.Now().Add(kubernetesKeyCreationLimit)))
		signer, err := make()
		require.NoError(t, other.DeleteKubernetesClusterCAs(context.Background(), kubeTenant, "prod"))
		return signer, err
	}})
	_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, ErrKubernetesClusterInterrupted)
	assert.Equal(t, 1, calls)
	assert.Equal(t, keysBefore, f.keyCount(t))
}

// A key creation given up on may still finish in the backend: the deletion
// finds that key too, also when it could not delete it at first.
func TestClusterCA_KeyMadeAfterItsCreationFailed(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keysBefore := f.keyCount(t)
	var finish func() (crypto.Signer, error)
	svc.SetTenantCAKeys(&slowKeys{TenantCAKeys: f.keys, create: func(_ context.Context, make func() (crypto.Signer, error)) (crypto.Signer, error) {
		finish = make
		return nil, context.DeadlineExceeded
	}})
	_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	_, err = finish()
	require.NoError(t, err)
	require.Equal(t, keysBefore+1, f.keyCount(t))

	svc.SetTenantCAKeys(&faultyClusterKeys{TenantCAKeys: f.keys, deleteErr: errDeleteDown})
	changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) {
		require.Len(t, tenant.IntermediateCAs, 1)
		tenant.IntermediateCAs[0].NotAfter = time.Now().Add(-time.Second)
	})
	require.ErrorIs(t, svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"), errDeleteDown)
	svc.SetTenantCAKeys(f.keys)
	require.NoError(t, svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"))
	assert.Equal(t, keysBefore, f.keyCount(t))
	assert.Empty(t, tenantRecord(t, svc, kubeTenant).IntermediateCAs)
}

func TestClusterCA_ConcurrentCreationsMakeOneSet(t *testing.T) {
	f := newInspectionFixture(t)
	first := f.replica(t)
	kubeRoot(t, first, kubeTenant)
	keysBefore := f.keyCount(t)
	const replicas = 4
	errs := make([]error, replicas)
	var wg sync.WaitGroup
	for i := range replicas {
		svc := f.replica(t)
		wg.Go(func() {
			_, errs[i] = svc.CreateKubernetesClusterCAs(context.Background(), kubeTenant, kubeReq("prod"))
		})
	}
	wg.Wait()
	made := 0
	for _, err := range errs {
		if err == nil {
			made++
			continue
		}
		require.ErrorIs(t, err, ErrKubernetesClusterExists)
	}
	assert.Equal(t, 1, made)
	assert.Equal(t, keysBefore+2, f.keyCount(t))
}

// A tenant's deletion releases the keys of its clusters' CAs too.
func TestClusterCA_TenantDeletionReleasesTheKeys(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	svc.PrepareTenantRelease(ctx, kubeTenant)(ctx)
	assert.Zero(t, f.keyCount(t))
}

// statusReadFails is a tenant service whose tenants cannot be read.
type statusReadFails struct {
	*fakeTenantServicer
	err error
}

func (f statusReadFails) GetTenant(context.Context, string) (*qrdbsdk.ServiceTenantInfo, error) {
	return nil, f.err
}

// Only the CAs of a tenant that is active, in go-qrdb and in its local
// record, issue. The CA records themselves do not change.
func TestKubernetesIssuerLookup_TenantMustBeActive(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	tenants := newFakeTenantServicer()
	_, err := tenants.CreateTenant(ctx, kubeTenant, "Kube", "")
	require.NoError(t, err)
	svc.SetTenantService(tenants)
	kubeRoot(t, svc, kubeTenant)
	made, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	issuer := kubeCert(t, made.ClusterCA)
	authority, _, cleanup := createTestInfrastructure(t)
	defer cleanup()
	svc.ServeKubernetesIssuers(authority)

	requireIssues := func(want bool, why string) {
		t.Helper()
		requireActiveIssuer(t, svc, kubeTenant, issuer, want)
		_, err := signKubeClient(t, f, authority, kubeTenant, made.ClusterCA)
		if want {
			require.NoError(t, err, why)
		} else {
			require.ErrorIs(t, err, ca.ErrKubernetesIssuer, why)
		}
	}
	setStatus := func(status qrdbsdk.TenantStatus) {
		t.Helper()
		_, err := tenants.UpdateTenant(ctx, kubeTenant, qrdbsdk.TenantPatch{Status: &status})
		require.NoError(t, err)
	}
	requireIssues(true, "active")
	for _, status := range []qrdbsdk.TenantStatus{qrdbsdk.TenantStatusSuspended, qrdbsdk.TenantStatusDisabled} {
		setStatus(status)
		requireIssues(false, string(status))
	}
	setStatus(qrdbsdk.TenantStatusActive)
	requireIssues(true, "active again")

	for _, status := range []string{entities.TenantStatusDeleted, entities.TenantStatusSuspended} {
		changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) { tenant.Status = status })
		requireIssues(false, "local record "+status)
	}
	changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) { tenant.Status = entities.TenantStatusActive })
	requireIssues(true, "local record active again")

	require.NoError(t, tenants.DeleteTenant(ctx, kubeTenant))
	requireIssues(false, "deleted in go-qrdb, local record left behind")

	errStatusDown := errors.New("tenant status unavailable")
	svc.SetTenantService(statusReadFails{fakeTenantServicer: tenants, err: errStatusDown})
	_, err = svc.kubernetesIssuer(ctx, kubeTenant, issuer)
	require.ErrorIs(t, err, errStatusDown)
}

// The lookup fails closed: a record it cannot read or parse is an error, not
// an answer.
func TestKubernetesIssuerLookup_FailsClosed(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	made, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	issuer := kubeCert(t, made.ClusterCA)

	record, err := svc.kubernetesIssuer(ctx, "no-such-tenant", issuer)
	require.NoError(t, err)
	assert.Equal(t, ca.KubernetesIssuerRecord{}, record)
	record, err = svc.kubernetesIssuer(ctx, kubeTenant, nil)
	require.NoError(t, err)
	assert.False(t, record.Active)

	changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) { tenant.RootCA.Status = entities.CAStatusRevoked })
	record, err = svc.kubernetesIssuer(ctx, kubeTenant, issuer)
	require.NoError(t, err)
	assert.Nil(t, record.Root, "a revoked root vouches for nothing")

	changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) {
		tenant.RootCA.Status, tenant.RootCA.CertificatePEM = entities.CAStatusActive, "damaged"
	})
	_, err = svc.kubernetesIssuer(ctx, kubeTenant, issuer)
	require.Error(t, err)

	dao, errStoreDown := svc.tenantDAO, errors.New("tenant store unavailable")
	svc.tenantDAO = &failingGetTenantDAO{GenericDAO: dao, getErr: errStoreDown}
	_, err = svc.kubernetesIssuer(ctx, kubeTenant, issuer)
	require.ErrorIs(t, err, errStoreDown)

	svc.tenantDAO = nil
	_, err = svc.kubernetesIssuer(ctx, kubeTenant, issuer)
	require.ErrorIs(t, err, ErrTenantCAKeysNotConfigured)
}
