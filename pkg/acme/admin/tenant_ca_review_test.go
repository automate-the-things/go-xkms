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

package admin

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// failingGetTenantDAO fails every Get while getErr is set.
type failingGetTenantDAO struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
	getErr error
}

func (d *failingGetTenantDAO) Get(ctx context.Context, id uint64) (*entities.Tenant, error) {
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
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{ID: tenantID, Name: "Read Fail"})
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
