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

package admin

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// failingGetTenantDAO fails every Get while getErr is set, after the first
// okCalls Gets.
type failingGetTenantDAO struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
	getErr  error
	okCalls int
}

func (d *failingGetTenantDAO) Get(ctx context.Context, id uint64) (*entities.Tenant, error) {
	if d.okCalls > 0 {
		d.okCalls--
		return d.GenericDAO.Get(ctx, id)
	}
	if d.getErr != nil {
		return nil, d.getErr
	}
	return d.GenericDAO.Get(ctx, id)
}

// TestTenantCA_RecordReadFailureNeverSelectsGlobalCA: after a restart, a
// tenant with its own CAs whose record cannot be read gets an error, not
// the global signing CA.
func TestTenantCA_RecordReadFailureNeverSelectsGlobalCA(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-read-fail"

	svc, _ := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Read Fail"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Read Fail Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	svc2, _ := f.lifetime(t)
	dao := &failingGetTenantDAO{GenericDAO: svc2.tenantDAO, getErr: errors.New("tenant store unavailable")}
	svc2.tenantDAO = dao
	_, _, err = svc2.GetTenantSigningCA(ctx, tenantID)
	require.Error(t, err, "a tenant whose record cannot be read must not sign with the global CA")
	// This service has no global CA: ErrNoSigningCAAvailable is the
	// global fallback answering.
	require.NotErrorIs(t, err, ErrNoSigningCAAvailable, "the global fallback was reached")

	// Once the store answers, the tenant's own root signs.
	dao.getErr = nil
	_, cert, err := svc2.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	require.Equal(t, "Read Fail Root", cert.Subject.CommonName)
}

// TestTenantCA_StaleMissingRootKeepsNewRoot: a service that saw the root
// missing, while another service has since created it again, refuses to
// create a root instead of removing the new one.
func TestTenantCA_StaleMissingRootKeepsNewRoot(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-stale-marker"

	svc, _ := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Stale"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Old Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	// The root key is gone; svc2 loads the tenant and marks the root missing.
	f.keyStorage, f.certStorage = storage.New(), storage.New()
	svc2, _ := f.lifetime(t)
	_, _, err = svc2.GetTenantSigningCA(ctx, tenantID)
	require.ErrorIs(t, err, ErrTenantCAKeyMissing)

	// Another service creates the root again.
	svc3, keys3 := f.lifetime(t)
	_, err = svc3.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Replica Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	// svc2 still holds the missing marker: it must not remove the new root.
	_, err = svc2.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Stale Root", KeyAlgorithm: "ECDSA"})
	require.ErrorIs(t, err, ErrTenantRootCAExists)
	cert, err := keys3.CACertificate(ctx, tenantID, kms.TenantRootCAID)
	require.NoError(t, err)
	require.Equal(t, "Replica Root", cert.Subject.CommonName)
}

// TestTenantCA_GlobalParentIntermediateKeepsTenantCAs: after a restart, an
// intermediate under the global CA is added to the tenant's CAs loaded from
// the record, and does not hide them.
func TestTenantCA_GlobalParentIntermediateKeepsTenantCAs(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	globalCA := createRootOnlyTestCA(t)
	const tenantID = "tenant-global-parent"

	svc, _ := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Global Parent"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Tenant Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	_, err = svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Tenant Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA", SetAsDefault: true,
	})
	require.NoError(t, err)

	// Restart with a global CA, then add an intermediate under it.
	svc2, _ := f.lifetime(t)
	svc2.AdminService = mustTenantAwareAdminService(t, globalCA, f.factory, f.qrdb, slog.Default(), "1.0.0").AdminService
	_, err = svc2.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Global Issuing", ParentType: "global", KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err)

	_, cert, err := svc2.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	require.Equal(t, "Tenant Issuing", cert.Subject.CommonName, "the tenant's default intermediate was hidden")
	_, err = svc2.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Second Root", KeyAlgorithm: "ECDSA"})
	require.ErrorIs(t, err, ErrTenantRootCAExists)
}

// TestTenantCA_CreationNeedsTheTenantRecord: a CA whose tenant record
// cannot be read to link it is not reported as created, and does not sign.
func TestTenantCA_CreationNeedsTheTenantRecord(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-no-linkage"

	svc, _ := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "No Linkage"})
	require.NoError(t, err)
	dao := &failingGetTenantDAO{GenericDAO: svc.tenantDAO, getErr: errors.New("tenant store unavailable"), okCalls: 1}
	svc.tenantDAO = dao
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Unlinked Root", KeyAlgorithm: "ECDSA"})
	require.Error(t, err, "a root without its tenant record link was reported created")
	_, _, err = svc.GetTenantSigningCA(ctx, tenantID)
	require.Error(t, err)

	dao.getErr = nil
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Linked Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	dao.getErr = errors.New("tenant store unavailable")
	_, err = svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Unlinked Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA", SetAsDefault: true,
	})
	require.Error(t, err, "an intermediate without its tenant record link was reported created")
	_, cert, err := svc.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	require.Equal(t, "Linked Root", cert.Subject.CommonName)
}

// TestTenantCA_ReplacedPurposeIntermediateIsSelected: once a purpose
// intermediate whose key is missing is created again, the tenant record
// selects the new one for that purpose.
func TestTenantCA_ReplacedPurposeIntermediateIsSelected(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-purpose-replace"
	const purpose = "server-auth"

	svc, keys := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Purpose"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Purpose Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	oldInt, err := svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Old Server", ParentType: "tenant", KeyAlgorithm: "ECDSA", Purpose: purpose, SetAsDefault: true,
	})
	require.NoError(t, err)
	require.NoError(t, keys.DeleteCA(ctx, tenantID, oldInt.ID))

	svc2, _ := f.lifetime(t)
	newInt, err := svc2.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "New Server", ParentType: "tenant", KeyAlgorithm: "ECDSA", Purpose: purpose,
	})
	require.NoError(t, err)

	tenant, err := svc2.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	require.NoError(t, err)
	info := tenant.GetSigningCA(purpose)
	require.NotNil(t, info.IntermediateCA)
	require.Equal(t, newInt.ID, info.IntermediateCA.ID, "the CA with no key is still selected for its purpose")
	def := tenant.GetDefaultIntermediateCA()
	require.NotNil(t, def)
	require.Equal(t, newInt.ID, def.ID, "the default still names the CA with no key")
}

// failingSaveTenantDAO fails every record write (Save and CompareAndSwap)
// while saveErr is set.
type failingSaveTenantDAO struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
	saveErr error
}

func (d *failingSaveTenantDAO) Save(ctx context.Context, tenant *entities.Tenant) error {
	if d.saveErr != nil {
		return d.saveErr
	}
	return d.GenericDAO.Save(ctx, tenant)
}

func (d *failingSaveTenantDAO) CompareAndSwap(ctx context.Context, expected, next *entities.Tenant) (bool, error) {
	if d.saveErr != nil {
		return false, d.saveErr
	}
	return d.GenericDAO.CompareAndSwap(ctx, expected, next)
}

// Review finding 5: a status change the tenant record did not take is an
// error, and the cached signer is left as the record holds it.
func TestTenantCA_IntermediateStatusUpdateNeedsTheSave(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-status-save"

	svc, _ := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Status Save"})
	require.NoError(t, err)
	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Status Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)
	intCA, err := svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Status Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA", SetAsDefault: true,
	})
	require.NoError(t, err)

	dao := &failingSaveTenantDAO{GenericDAO: svc.tenantDAO, saveErr: errors.New("tenant store unavailable")}
	svc.tenantDAO = dao
	err = svc.UpdateTenantIntermediateCAStatus(ctx, tenantID, intCA.ID, "revoked")
	require.Error(t, err, "a status change the record did not take was reported done")

	_, cert, err := svc.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	require.Equal(t, "Status Issuing", cert.Subject.CommonName, "the cache dropped a signer the record still holds active")

	dao.saveErr = nil
	require.NoError(t, svc.UpdateTenantIntermediateCAStatus(ctx, tenantID, intCA.ID, "revoked"))
	_, cert, err = svc.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	require.Equal(t, "Status Root", cert.Subject.CommonName)
}

// Review finding 8: a root key left by a creation that stopped before the
// record linked it does not refuse the next creation.
func TestTenantCA_UnlinkedRootKeyDoesNotBlockCreation(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-unlinked-root"

	svc, keys := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Unlinked Root"})
	require.NoError(t, err)
	// The process stopped after the key was made, before the record named it.
	_, err = keys.CreateCAKey(ctx, tenantID, kms.TenantRootCAID, x509.ECDSA)
	require.NoError(t, err)

	svc2, _ := f.lifetime(t)
	svc2.SetTenantService(svc.tenantSvc)
	_, err = svc2.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Retried Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err, "an unlinked root key refused the retry")
	_, cert, err := svc2.GetTenantSigningCA(ctx, tenantID)
	require.NoError(t, err)
	require.Equal(t, "Retried Root", cert.Subject.CommonName)
}

// Review finding 10: a go-qrdb tenant with no ACME tenant record (made
// before the ACME rows were) provisions a CA; its record is written then.
func TestTenantCA_QRDBTenantWithoutRecordProvisions(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-pre-upgrade"

	svc, _ := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Pre Upgrade"})
	require.NoError(t, err)
	record, err := svc.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	require.NoError(t, err)
	require.NoError(t, svc.tenantDAO.Delete(ctx, record))

	_, err = svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Upgraded Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err, "a go-qrdb tenant without an ACME record could not provision a root")
	_, err = svc.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Upgraded Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA", SetAsDefault: true,
	})
	require.NoError(t, err)
	record, err = svc.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	require.NoError(t, err)
	require.NotNil(t, record.RootCA)
	require.Len(t, record.IntermediateCAs, 1)

	// A tenant go-qrdb does not hold is still not found.
	_, err = svc.CreateTenantRootCA(ctx, "tenant-nowhere", CreateTenantRootCARequest{CommonName: "Nowhere", KeyAlgorithm: "ECDSA"})
	require.ErrorIs(t, err, ErrTenantNotFound)
}

// Review finding 11: with no tenant record store, no tenant CA key is made:
// the CA would not be found after a restart, and its key would refuse the
// next creation.
func TestTenantCA_NoRecordStoreMakesNoKey(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const tenantID = "tenant-no-store"

	svc, keys := f.lifetime(t)
	svc.tenantDAO = nil
	_, err := svc.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Unstored Root", KeyAlgorithm: "ECDSA"})
	require.ErrorIs(t, err, ErrTenantCAKeysNotConfigured)
	_, err = keys.CASigner(ctx, tenantID, kms.TenantRootCAID)
	require.Error(t, err, "a root key was made with no record store to find it")
}

// interleavingWriteTenantDAO runs between once, just before its first record
// write: another replica's update lands between this replica's read of the
// record and its write.
type interleavingWriteTenantDAO struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
	once    sync.Once
	between func()
}

func (d *interleavingWriteTenantDAO) Save(ctx context.Context, tenant *entities.Tenant) error {
	d.once.Do(d.between)
	return d.GenericDAO.Save(ctx, tenant)
}

func (d *interleavingWriteTenantDAO) CompareAndSwap(ctx context.Context, expected, next *entities.Tenant) (bool, error) {
	d.once.Do(d.between)
	return d.GenericDAO.CompareAndSwap(ctx, expected, next)
}

// TestTenantCA_ConcurrentIntermediatesAcrossReplicasAreKept: two replicas
// sharing the tenant record store each create an intermediate, the second
// one's landing between the first's read of the record and its write. Both
// intermediates stay in the durable inventory.
func TestTenantCA_ConcurrentIntermediatesAcrossReplicasAreKept(t *testing.T) {
	ctx := context.Background()
	const tenantID = "replicas"
	f := newTenantCARestartFixture(t)

	svcA, _ := f.lifetime(t)
	_, err := svcA.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Replicas"})
	require.NoError(t, err)
	_, err = svcA.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Replicas Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	svcB, _ := f.lifetime(t)
	var intB *TenantIntCAInfo
	var errB error
	svcA.tenantDAO = &interleavingWriteTenantDAO{GenericDAO: svcA.tenantDAO, between: func() {
		intB, errB = svcB.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
			CommonName: "Replica B Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA",
		})
	}}
	intA, err := svcA.CreateTenantIntermediateCA(ctx, tenantID, CreateTenantIntermediateCARequest{
		CommonName: "Replica A Issuing", ParentType: "tenant", KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err)
	require.NoError(t, errB)
	require.NotNil(t, intB)

	dao, err := f.factory.TenantDAO()
	require.NoError(t, err)
	record, err := dao.Get(ctx, entities.StringToEntityID(tenantID))
	require.NoError(t, err)
	ids := make([]string, 0, len(record.IntermediateCAs))
	for _, ica := range record.IntermediateCAs {
		ids = append(ids, ica.ID)
	}
	require.ElementsMatch(t, []string{intA.ID, intB.ID}, ids, "an intermediate another replica created meanwhile is kept")
}

// recreatingDeleteTenants is a tenant service on which, right after a
// deletion commits, another replica makes a tenant again under the ID.
type recreatingDeleteTenants struct {
	*fakeTenantServicer
	after func()
}

func (d recreatingDeleteTenants) DeleteTenant(ctx context.Context, tenantID string) error {
	err := d.fakeTenantServicer.DeleteTenant(ctx, tenantID)
	if err == nil {
		d.after()
	}
	return err
}

// TestTenantCA_DeleteKeepsTenantMadeAgainUnderTheID: a tenant made again
// under the ID between the deletion's commit and its release keeps its
// record and its root CA key; the deleted tenant's release removes neither.
func TestTenantCA_DeleteKeepsTenantMadeAgainUnderTheID(t *testing.T) {
	ctx := context.Background()
	const tenantID = "reused"
	f := newTenantCARestartFixture(t)
	tenants := newFakeTenantServicer()

	svcA, _ := f.lifetime(t)
	svcA.SetTenantService(tenants)
	_, err := svcA.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "Old"})
	require.NoError(t, err)
	_, err = svcA.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "Old Root", KeyAlgorithm: "ECDSA"})
	require.NoError(t, err)

	svcB, keysB := f.lifetime(t)
	// svcA holds the lifecycle lock: the new tenant comes from a writer
	// without it.
	svcB.SetTenantService(unlockedTenants{&hookedTenants{fakeTenantServicer: tenants}})
	var errB error
	svcA.SetTenantService(recreatingDeleteTenants{fakeTenantServicer: tenants, after: func() {
		if _, errB = svcB.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: tenantID, Name: "New"}); errB != nil {
			return
		}
		_, errB = svcB.CreateTenantRootCA(ctx, tenantID, CreateTenantRootCARequest{CommonName: "New Root", KeyAlgorithm: "ECDSA"})
	}})
	require.NoError(t, svcA.DeleteTenant(ctx, tenantID))
	require.NoError(t, errB)

	record, err := svcB.TenantRecord(ctx, tenantID)
	require.NoError(t, err)
	require.NotNil(t, record, "the deleted tenant's cleanup removed the record of the tenant made again")
	require.NotNil(t, record.RootCA)
	_, err = keysB.CASigner(ctx, tenantID, kms.TenantRootCAID)
	require.NoError(t, err, "the deleted tenant's release removed the root key of the tenant made again")
}
