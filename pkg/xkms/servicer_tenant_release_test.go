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

package xkms

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cleanupFailingDeleteTenants is a tenant service whose deletion commits
// but whose cleanup after the commit fails.
type cleanupFailingDeleteTenants struct {
	*fakeTenantServicer
	err     error
	deleted bool
}

func (f *cleanupFailingDeleteTenants) DeleteTenant(context.Context, string) error {
	f.deleted = true
	return f.err
}

func (f *cleanupFailingDeleteTenants) GetTenant(context.Context, string) (*qrdbsdk.ServiceTenantInfo, error) {
	if f.deleted {
		return nil, qrdbsdk.ErrTenantMissing
	}
	return &qrdbsdk.ServiceTenantInfo{ID: "acme"}, nil
}

// recordReleaseRecords records the release and the record removal.
type recordReleaseRecords struct {
	releaseRecords
	recordDeleted bool
}

func (r *recordReleaseRecords) DeleteTenantRecord(context.Context, string) error {
	r.recordDeleted = true
	return nil
}

// A deletion that commits but reports a cleanup error after the commit
// still releases the tenant's CA and ACME data and removes its record.
func TestDeleteTenant_CommittedDeleteWithCleanupErrorReleases(t *testing.T) {
	failure := errors.New("login key cleanup failed")
	records := &recordReleaseRecords{}
	svc := &XKMSService{}
	svc.SetTenantRecords(records)
	svc.SetTenantService(&cleanupFailingDeleteTenants{fakeTenantServicer: &fakeTenantServicer{}, err: failure})

	require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), failure)
	assert.True(t, records.released, "a committed delete did not release the tenant's data")
	assert.True(t, records.recordDeleted, "a committed delete kept the tenant record")
}
