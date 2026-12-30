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

//go:build kubernetes

package admin

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// pendingIDs returns the IDs of the CAs that cas names as pending deletion.
func pendingIDs(cas *KubernetesClusterCAs) []string {
	ids := []string{}
	for _, info := range cas.PendingDeletion {
		ids = append(ids, info.ID)
	}
	return ids
}

// TestClusterCA_SweepAfterFailedDelete checks that a rotation which could not
// delete the replaced keys names them, that every read does so too, and that
// a sweep deletes them while the active pair stays as it is.
func TestClusterCA_SweepAfterFailedDelete(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	made, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	assert.Empty(t, made.PendingDeletion)
	replaced := []string{made.ClusterCA.ID, made.FrontProxyCA.ID}
	count := f.keyCount(t)

	keys := &faultyKeys{TenantCAKeys: f.keys, deleteErr: errDeleteDown}
	svc.SetTenantCAKeys(keys)
	rotated, err := svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	assert.ElementsMatch(t, replaced, pendingIDs(rotated), "the answer names what is left to delete")
	requirePending := func(want []string) {
		t.Helper()
		read, err := svc.GetKubernetesClusterCAs(ctx, kubeTenant, "prod")
		require.NoError(t, err)
		assert.ElementsMatch(t, want, pendingIDs(read))
		assert.Equal(t, rotated.ClusterCA, read.ClusterCA)
		assert.Equal(t, rotated.FrontProxyCA, read.FrontProxyCA)
	}
	requirePending(replaced)

	// A sweep that fails too says so, and the keys stay named.
	_, err = svc.SweepKubernetesClusterCAs(ctx, kubeTenant, "prod")
	require.ErrorIs(t, err, errDeleteDown)
	requirePending(replaced)
	assert.Equal(t, count+2, f.keyCount(t))

	// The second sweep has nothing left to delete and succeeds as well.
	keys.deleteErr = nil
	for range 2 {
		swept, err := svc.SweepKubernetesClusterCAs(ctx, kubeTenant, "prod")
		require.NoError(t, err)
		assert.Empty(t, swept.PendingDeletion)
		assert.Len(t, swept.Previous, 2, "a replaced CA stays listed until it expires")
		requirePending(nil)
		assert.Equal(t, count, f.keyCount(t))
	}
	requireActiveIssuer(t, svc, kubeTenant, kubeCert(t, rotated.ClusterCA), true)
	requireActiveIssuer(t, svc, kubeTenant, kubeCert(t, rotated.FrontProxyCA), true)

	// The active pair still has its keys: it is rotated and deleted as usual.
	require.NoError(t, svc.DeleteKubernetesClusterCAs(ctx, kubeTenant, "prod"))
	assert.Equal(t, count-2, f.keyCount(t))
}

func TestClusterCA_SweepWithNothingPending(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keysBefore := f.keyCount(t)
	made, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)

	swept, err := svc.SweepKubernetesClusterCAs(ctx, kubeTenant, "prod")
	require.NoError(t, err)
	assert.Equal(t, made, swept)
	assert.Equal(t, keysBefore+2, f.keyCount(t), "the active pair keeps its keys")
}

func TestClusterCA_SweepRefusals(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)

	_, err = svc.SweepKubernetesClusterCAs(ctx, kubeTenant, "staging")
	require.ErrorIs(t, err, ErrKubernetesClusterNotFound)
	_, err = svc.SweepKubernetesClusterCAs(ctx, "other-tenant", "prod")
	require.ErrorIs(t, err, ErrKubernetesClusterNotFound)
	_, err = svc.SweepKubernetesClusterCAs(ctx, kubeTenant, "../prod")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrKubernetesClusterNotFound)
	svc.SetTenantCAKeys(nil)
	_, err = svc.SweepKubernetesClusterCAs(ctx, kubeTenant, "prod")
	require.ErrorIs(t, err, ErrTenantCAKeysNotConfigured)
}

// TestClusterCA_SweepInactiveTenant checks that the keys of replaced CAs are
// deleted for a tenant that is not active, as a deletion of the cluster does,
// and that the sweep gives such a tenant nothing it can issue with.
func TestClusterCA_SweepInactiveTenant(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	tenants := newFakeTenantServicer()
	_, err := tenants.CreateTenant(ctx, kubeTenant, "Kube", "")
	require.NoError(t, err)
	svc.SetTenantService(tenants)
	kubeRoot(t, svc, kubeTenant)
	_, err = svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	count := f.keyCount(t)
	svc.SetTenantCAKeys(&faultyKeys{TenantCAKeys: f.keys, deleteErr: errDeleteDown})
	rotated, err := svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	require.Len(t, rotated.PendingDeletion, 2)

	suspended := qrdbsdk.TenantStatusSuspended
	_, err = tenants.UpdateTenant(ctx, kubeTenant, qrdbsdk.TenantPatch{Status: &suspended})
	require.NoError(t, err)
	changeKubeRecord(t, svc, kubeTenant, func(tenant *entities.Tenant) { tenant.Status = entities.TenantStatusSuspended })
	svc.SetTenantCAKeys(f.keys)
	swept, err := svc.SweepKubernetesClusterCAs(ctx, kubeTenant, "prod")
	require.NoError(t, err)
	assert.Empty(t, swept.PendingDeletion)
	assert.Equal(t, rotated.ClusterCA.ID, swept.ClusterCA.ID)
	assert.Equal(t, count, f.keyCount(t))
	assert.Equal(t, entities.TenantStatusSuspended, tenantRecord(t, svc, kubeTenant).Status)
	requireActiveIssuer(t, svc, kubeTenant, kubeCert(t, rotated.ClusterCA), false)
}

// TestClusterCA_SweepOverREST rotates with a key backend that deletes nothing
// and sweeps afterwards, through the admin API's handlers.
func TestClusterCA_SweepOverREST(t *testing.T) {
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	_, err := svc.CreateKubernetesClusterCAs(context.Background(), kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	h := NewTenantHandlers(svc, slog.New(slog.DiscardHandler))
	send := func(serve http.HandlerFunc, wantCode, wantPending int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, kubernetesClustersURL, http.NoBody)
		req = mux.SetURLVars(req, map[string]string{"id": kubeTenant, "cluster": "prod"})
		rec := httptest.NewRecorder()
		serve(rec, addUserToRequest(req, createAdminUser(kubeTenant)))
		require.Equal(t, wantCode, rec.Code, rec.Body)
		var answer struct {
			PendingDeletion []struct {
				ID string `json:"id"`
			} `json:"pending_deletion"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
		assert.Len(t, answer.PendingDeletion, wantPending)
	}

	svc.SetTenantCAKeys(&faultyKeys{TenantCAKeys: f.keys, deleteErr: errDeleteDown})
	send(h.RotateTenantKubernetesClusterCAs, http.StatusOK, 2)
	send(h.SweepTenantKubernetesClusterCAs, http.StatusInternalServerError, 0)
	send(h.GetTenantKubernetesClusterCAs, http.StatusOK, 2)
	svc.SetTenantCAKeys(f.keys)
	send(h.SweepTenantKubernetesClusterCAs, http.StatusOK, 0)
	send(h.GetTenantKubernetesClusterCAs, http.StatusOK, 0)
}
