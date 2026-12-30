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
	"io"
	"log/slog"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	acmestorage "github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestQRDB opens a standalone, memory-engine datastore -- a real
// in-process go-qrdb node -- and returns its client, the same
// *qrdbsdk.Client xkmsd hands the admin service. The datastore closes when
// the test ends.
func newTestQRDB(t testing.TB) QRDBClient {
	t.Helper()
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Engine: "memory", Path: t.TempDir()},
	}
	ds, err := datastore.Open(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, ds.Close()) })
	return ds.Client()
}

// mustTenantAwareAdminService constructs a TenantAwareAdminService and fails
// the test immediately if construction errors. It exists so the ~130 call
// sites across this package's test files don't each need to thread a second
// return value through NewTenantAwareAdminService, which refuses to
// construct a service when a storageFactory claims tenant-aware support
// (storage.TenantAwareFactory) but fails to produce its TenantDAO (see
// TenantDAOInitError). Every test file in this package passes either a nil
// storageFactory or a working TenantAwareFactory, so that refusal path
// never fires through this helper;
// TestNewTenantAwareAdminService_TenantDAOFailure in tenant_service_test.go
// exercises it directly against the two-return-value constructor instead.
//
// This file carries no build tag deliberately: certpolicy_test.go and
// tenant_qrdb_test.go call this helper and are themselves unconstrained, so
// the helper must build under every tag combination too.
func mustTenantAwareAdminService(
	t testing.TB,
	certificateAuthority ca.TCGCA,
	storageFactory acmestorage.Factory,
	qrdbService QRDBClient,
	logger *slog.Logger,
	version string,
) *TenantAwareAdminService {
	t.Helper()
	svc, err := NewTenantAwareAdminService(certificateAuthority, storageFactory, qrdbService, logger, version, nil)
	require.NoError(t, err)
	svc.SetTenantCAKeys(newSoftwareTenantCAKeys(t))
	withTenantRecordStore(t, svc)
	return svc
}

// enabledTrail is an audit trail that is switched on and keeps nothing.
type enabledTrail struct{ audit.NoOpLogger }

func (*enabledTrail) Enabled() bool { return true }

// allowEvidenceWaiver wires svc so that every authenticated caller may change
// a tenant's WaiveEndorseEvidence, and returns the context of one.
func allowEvidenceWaiver(svc *TenantAwareAdminService) context.Context {
	svc.SetEvidenceWaiverControl(NewPermissionGate(auth.NewAuthorizer(nil), slog.Default()), &enabledTrail{})
	return auth.WithIdentity(context.Background(), &auth.Identity{Subject: "platform-admin", TenantID: qrdbsdk.SystemTenantID})
}

// withTenantRecordStore gives svc an in-memory tenant record store if it has
// none: a tenant CA is made only where a record store keeps it.
func withTenantRecordStore(t testing.TB, svc *TenantAwareAdminService) {
	t.Helper()
	if svc.tenantDAO != nil {
		return
	}
	kv, err := kvadapter.New(storage.NewMemory())
	require.NoError(t, err)
	records, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)
	svc.tenantDAO, err = records.TenantDAO()
	require.NoError(t, err)
}

// saveTenantRecordWithIntermediates writes the tenant record a cached
// tenant CA entry stands for, naming the given intermediates.
func saveTenantRecordWithIntermediates(t testing.TB, svc *TenantAwareAdminService, tenantID string, caIDs ...string) {
	t.Helper()
	record := newTenantEntity(tenantID, tenantID, nil)
	for _, id := range caIDs {
		record.IntermediateCAs = append(record.IntermediateCAs, &entities.TenantIntermediateCA{ID: id, Status: entities.CAStatusActive})
	}
	require.NoError(t, svc.tenantDAO.Save(context.Background(), record))
}

// newSoftwareTenantCAKeys returns the production tenant CA key service over
// an in-memory software backend.
func newSoftwareTenantCAKeys(t testing.TB) *backendkms.Service {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	return backendkms.NewForBackend(base)
}
