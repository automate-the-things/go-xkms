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
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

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
