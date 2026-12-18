//go:build codec_json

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

package handlers

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The ACME tenant record starts active and UpdateTenantStatus never moves it:
// the authoritative status does. An account of a tenant suspended there
// neither orders nor finalizes, and a failed status read refuses both.
func TestTenantStatus_AuthoritativeStatusGatesOrderAndFinalize(t *testing.T) {
	cases := []struct {
		name       string
		status     TenantStatusFunc
		wantErr    error
		wantCode   int
		wantOrders bool
	}{
		{
			name:     "suspended in the authority",
			status:   func(context.Context, string) (bool, error) { return false, nil },
			wantErr:  ErrTenantInactive,
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "status read fails",
			status:   func(context.Context, string) (bool, error) { return false, errors.New("tenant service down") },
			wantErr:  ErrTenantStatusUnavailable,
			wantCode: http.StatusInternalServerError,
		},
		{
			name:       "active in the authority",
			status:     func(context.Context, string) (bool, error) { return true, nil },
			wantCode:   http.StatusCreated,
			wantOrders: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenantDAO := &mockTenantDAOSimple{tenants: map[string]*entities.Tenant{
				"tenant-1": {ID: "tenant-1", Status: entities.TenantStatusActive},
			}}
			service, _, cleanup := setupTenantCAService(t, tenantDAO)
			defer cleanup()
			var asked []string
			service.tenantStatus = func(ctx context.Context, id string) (bool, error) {
				asked = append(asked, id)
				return tc.status(ctx, id)
			}
			service.challengeMap["http-01"] = func(*net.Resolver, common.CertificateAuthority, string, string, string, string) error {
				return nil
			}

			_, resolveErr := service.resolveTenantSigningCA(context.Background(),
				&entities.ACMEAccount{ID: 1, TenantID: "tenant-1"}, entities.CAPurposeGeneral)
			if tc.wantErr != nil {
				assert.ErrorIs(t, resolveErr, tc.wantErr, "finalize resolves the signing CA through the status check")
			} else {
				assert.NoError(t, resolveErr)
			}

			key := generateTestKey(t)
			account := createTestAccount(t, service, key)
			account.TenantID = "tenant-1"
			accountDAO, err := service.storageFactory.AccountDAO()
			require.NoError(t, err)
			require.NoError(t, accountDAO.Save(context.Background(), account))

			payload := NewOrderRequest{Identifiers: []entities.ACMEIdentifier{{Type: common.AuthzTypeDNS, Value: "example.com"}}}
			req := createJWSRequest(t, service, key, service.baseRESTURI+"/acme/new-order", payload, true, account.ID)
			resp := httptest.NewRecorder()
			service.NewOrderHandler(resp, req)
			assert.Equal(t, tc.wantCode, resp.Code, resp.Body.String())
			assert.Contains(t, asked, "tenant-1")

			if tc.wantErr != nil {
				_, order := finalizeTenantOrder(t, service, key, account)
				assert.Equal(t, common.StatusInvalid, order.Status, "a ready order is not finalized either")
			}
		})
	}
}


// A TCG-CSR-IDEVID finalize (enroll-01) is refused for an account of a
// tenant that is not active, as an x509 finalize is: the order is failed
// before the CSR is bound to any activation.
func TestTenantStatus_SuspendedTenantCannotFinalizeEnrollOrder(t *testing.T) {
	ctx := context.Background()
	tenantDAO := &mockTenantDAOSimple{tenants: map[string]*entities.Tenant{
		"tenant-1": {ID: "tenant-1", Status: entities.TenantStatusActive},
	}}
	service, _, cleanup := setupTenantCAService(t, tenantDAO)
	defer cleanup()
	service.tenantStatus = func(context.Context, string) (bool, error) { return false, nil }

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	account.TenantID = "tenant-1"
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, accountDAO.Save(ctx, account))

	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady
	order.Identifiers = []entities.ACMEIdentifier{{Type: common.AuthzTypePermanentIdentifier, Value: "device-1"}}
	require.NoError(t, orderDAO.Save(ctx, order))

	// Not an x509 CSR: the handler takes it for a TCG-CSR-IDEVID.
	payload := OrderFinalizeRequest{CSR: base64.RawURLEncoding.EncodeToString([]byte("tcg-csr-idevid"))}
	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})
	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	assert.Equal(t, http.StatusUnauthorized, resp.Code, resp.Body.String())
	persisted, err := orderDAO.Get(ctx, order.ID)
	require.NoError(t, err)
	assert.Equal(t, common.StatusInvalid, persisted.Status, "the ready enroll-01 order must not stay finalizable")
}

// A service with no status source keeps the record check alone, and an
// account with no tenant is never looked up.
func TestTenantStatus_NoSourceOrNoTenantPasses(t *testing.T) {
	service := &RestService{}
	assert.NoError(t, service.checkTenantOperational(context.Background(), "tenant-1"))
	service.tenantStatus = func(context.Context, string) (bool, error) {
		t.Fatal("an account with no tenant has no status to read")
		return false, nil
	}
	assert.NoError(t, service.checkTenantOperational(context.Background(), ""))
}

// The authoritative status is checked before any ACME tenant lookup can
// return: an account of a suspended tenant with no ACME tenant record is
// refused as inactive, not as a missing record, and the status is read.
func TestTenantStatus_CheckedBeforeTenantRecordLookup(t *testing.T) {
	service, _, cleanup := setupTenantCAService(t, &mockTenantDAOSimple{tenants: map[string]*entities.Tenant{}})
	defer cleanup()
	var asked []string
	service.tenantStatus = func(_ context.Context, id string) (bool, error) {
		asked = append(asked, id)
		return false, nil
	}
	_, err := service.resolveTenantSigningCA(context.Background(),
		&entities.ACMEAccount{ID: 1, TenantID: "tenant-without-record"}, entities.CAPurposeGeneral)
	assert.ErrorIs(t, err, ErrTenantInactive)
	assert.Equal(t, []string{"tenant-without-record"}, asked)
}
