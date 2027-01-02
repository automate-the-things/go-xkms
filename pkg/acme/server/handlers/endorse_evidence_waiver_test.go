//go:build codec_json

// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// heldPermissions is an RBAC client whose every caller holds exactly these
// permissions.
type heldPermissions map[string]bool

func (h heldPermissions) Authorize(_ context.Context, _ *qrdbtransport.Identity, resource, action string) error {
	if !h[resource+":"+action] {
		return &qrdbsdk.PermissionDeniedError{}
	}
	return nil
}

func (heldPermissions) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (heldPermissions) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

// knownTenants is a tenant service that holds every tenant it is asked for.
// Its other methods are the nil interface's, and panic.
type knownTenants struct{ qrdbsdk.ServiceTenantServicer }

func (knownTenants) GetTenant(_ context.Context, id string) (*qrdbsdk.ServiceTenantInfo, error) {
	return &qrdbsdk.ServiceTenantInfo{ID: id, Name: "Evidence", Status: qrdbsdk.TenantStatusActive}, nil
}

func (knownTenants) UpdateTenant(_ context.Context, id string, patch qrdbsdk.TenantPatch) (*qrdbsdk.ServiceTenantInfo, error) {
	return &qrdbsdk.ServiceTenantInfo{ID: id, Name: patch.Name, Status: qrdbsdk.TenantStatusActive}, nil
}

// TestEndorse_OptOutNeedsItsPermission proves, from the admin service to the
// endorse-01 answer over one tenant store, that an administrator who may
// change every other tenant setting but not this one opens nothing, and that
// the change made with the permission is audited with both values.
func TestEndorse_OptOutNeedsItsPermission(t *testing.T) {
	setup := newEndorseEvidenceSetup(t, true)
	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	records, err := objstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)
	tenants, err := records.TenantDAO()
	require.NoError(t, err)
	setup.service.storageFactory = setup.service.storageFactory.(*evidenceTenantFactory).Factory
	setup.service.tenants = tenants

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	service, err := admin.NewTenantAwareAdminService(nil, nil, nil, logger, "test", nil)
	require.NoError(t, err)
	service.SetTenantService(knownTenants{})
	service.SetTenantDAO(tenants)
	trail := newAuditTrail(t, config.ACMEAuditConfig{})
	held := heldPermissions{"tenants:update": true}
	service.SetEvidenceWaiverControl(admin.NewPermissionGate(auth.NewAuthorizer(held), logger), trail.logger)

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "tenant-admin", TenantID: setup.account.TenantID})
	waive := true
	update := func(settings *admin.TenantSettingsInfo) error {
		_, err := service.UpdateTenant(ctx, setup.account.TenantID, admin.UpdateTenantRequest{Name: "Evidence", Settings: settings})
		return err
	}
	require.NoError(t, update(&admin.TenantSettingsInfo{MaxCertificates: 7}), "the other settings need no more than before")

	var denied *qrdbsdk.PermissionDeniedError
	require.ErrorAs(t, update(&admin.TenantSettingsInfo{MaxCertificates: 9, WaiveEndorseEvidence: &waive}), &denied)
	stored, err := tenants.Get(ctx, entities.StringToEntityID(setup.account.TenantID))
	require.NoError(t, err)
	assert.False(t, stored.Settings.WaiveEndorseEvidence)
	assert.Equal(t, 7, stored.Settings.MaxCertificates, "no part of a refused update is applied")
	_, challenge := setup.post(t, nil)
	require.Equal(t, common.StatusInvalid, challenge.Status)
	assert.Contains(t, fmt.Sprint(challenge.Error), "requires hardware evidence")
	trail.expectEvents(t, "event_type=EVIDENCE_WAIVER_CHANGED", 0)

	held["acme_endorsements:waive_evidence"] = true
	require.NoError(t, update(&admin.TenantSettingsInfo{WaiveEndorseEvidence: &waive}))
	setup.reopen(t)
	_, challenge = setup.post(t, nil)
	assert.Equal(t, common.StatusValid, challenge.Status)
	changed := trail.expectEvents(t, "event_type=EVIDENCE_WAIVER_CHANGED", 1).Items[0]
	assert.Equal(t, "admin:tenant-admin", changed.Actor)
	assert.Equal(t, "tenant:"+setup.account.TenantID, changed.Resource)
	assert.Equal(t, false, changed.Details["old_value"])
	assert.Equal(t, true, changed.Details["new_value"])
}

// TestEndorse_OptOutIsNeverRecordedAsHardwareRooted carries what the
// challenge handler stored into finalize and reads the certificate's audit
// record: only an answer whose evidence verified is recorded as verified.
func TestEndorse_OptOutIsNeverRecordedAsHardwareRooted(t *testing.T) {
	issue := func(t *testing.T, required, withEvidence bool) (challenge, certificate map[string]interface{}) {
		t.Helper()
		trail := newAuditTrail(t, config.ACMEAuditConfig{})
		setup := newEndorseEvidenceSetup(t, required)
		setup.service.SetAuditLogger(trail.logger)
		var evidence interface{}
		if withEvidence {
			evidence = setup.device.evidence(t, setup.nonce, setup.identifier)
		}
		_, answered := setup.post(t, evidence)
		require.Equal(t, common.StatusValid, answered.Status)

		f := newEndorse01Fixture(t)
		f.service.SetAuditLogger(trail.logger)
		f.authz.Challenges[0].DeviceAttestation = answered.DeviceAttestation
		authzDAO, err := f.service.storageFactory.AuthorizationDAO(f.account.ID)
		require.NoError(t, err)
		require.NoError(t, authzDAO.Save(context.Background(), f.authz))
		resp := f.finalize(t, createEndorse01CSR(t, &x509.CertificateRequest{}, endorse01CSRKey(t)))
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

		return trail.expectEvents(t, "event_type=ENDORSEMENT_VERIFIED", 1).Items[0].Details,
			trail.expectEvents(t, "event_type=CERTIFICATE_ISSUED", 1).Items[0].Details
	}

	t.Run("no evidence under the opt-out", func(t *testing.T) {
		challenge, certificate := issue(t, false, false)
		assert.Equal(t, "not required", challenge["hardware_evidence"])
		assert.Equal(t, "not required", certificate["hardware_evidence"])
		assert.NotContains(t, certificate, "evidence_format")
		assert.NotContains(t, certificate, "evidence_policy")
		assert.Equal(t, "endorse-kid", challenge["factory_record"])
		assert.Equal(t, "endorse-kid", certificate["factory_record"])
	})

	// The policy and the outcome are told apart: a tenant that waives the
	// evidence can still be sent some, and it is verified all the same.
	for policy, required := range map[string]bool{"required": true, "optional": false} {
		t.Run("verified evidence that was "+policy, func(t *testing.T) {
			challenge, certificate := issue(t, required, true)
			assert.Equal(t, "verified", certificate["hardware_evidence"])
			assert.Equal(t, string(testHardwareFormat), certificate["evidence_format"])
			for _, details := range []map[string]interface{}{challenge, certificate} {
				assert.Equal(t, policy, details["evidence_policy"])
				assert.Equal(t, "endorse-kid", details["factory_record"])
			}
		})
	}
}
