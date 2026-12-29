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

//go:build !integration

package server

import (
	"context"
	"testing"
	"time"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// --- Proto Conversion Edge Case Tests ---

func TestCov90_ConvertAdminEABToProto_WithDeviceInfo(t *testing.T) {
	eab := &admin.EABInfo{
		ID:       "eab-123",
		TenantID: "tenant-1",
		DeviceInfo: &admin.EABDeviceInfoDTO{
			DeviceID:           "device-1",
			Manufacturer:       "ACME",
			Model:              "Model X",
			EKPublicKeyHash:    "hash123",
			TPMManufacturer:    "TPM Inc",
			TPMFirmwareVersion: "1.0.0",
			Metadata:           map[string]string{"key": "value"},
		},
		CreatedAt: time.Now(),
	}

	result := convertAdminEABToProto(eab)

	assert.NotNil(t, result)
	assert.NotNil(t, result.DeviceInfo)
	assert.Equal(t, "device-1", result.DeviceInfo.DeviceId)
	assert.Equal(t, "ACME", result.DeviceInfo.Manufacturer)
	assert.Equal(t, "TPM Inc", result.DeviceInfo.TpmManufacturer)
}

func TestCov90_ConvertAdminEABToProto_WithTimes(t *testing.T) {
	now := time.Now()
	usedAt := now.Add(-time.Hour)
	expiresAt := now.Add(24 * time.Hour)

	eab := &admin.EABInfo{
		ID:        "eab-123",
		TenantID:  "tenant-1",
		CreatedAt: now,
		UsedAt:    &usedAt,
		ExpiresAt: &expiresAt,
	}

	result := convertAdminEABToProto(eab)

	assert.NotNil(t, result.CreatedAt)
	assert.NotNil(t, result.UsedAt)
	assert.NotNil(t, result.ExpiresAt)
}

func TestCov90_ConvertProtoDeviceInfoToAdmin_WithAllFields(t *testing.T) {
	deviceInfo := &adminv1.EABDeviceInfo{
		DeviceId:           "device-123",
		Manufacturer:       "ACME Corp",
		Model:              "Model X",
		EkPublicKeyHash:    "sha256:abc123",
		TpmManufacturer:    "TPM Inc",
		TpmFirmwareVersion: "2.0.0",
		Metadata:           map[string]string{"key1": "value1", "key2": "value2"},
	}

	result := convertProtoDeviceInfoToAdmin(deviceInfo)

	assert.NotNil(t, result)
	assert.Equal(t, "device-123", result.DeviceID)
	assert.Equal(t, "ACME Corp", result.Manufacturer)
	assert.Equal(t, "Model X", result.Model)
	assert.Equal(t, "sha256:abc123", result.EKPublicKeyHash)
	assert.Equal(t, "TPM Inc", result.TPMManufacturer)
	assert.Equal(t, "2.0.0", result.TPMFirmwareVersion)
	assert.Len(t, result.Metadata, 2)
}

// --- gRPC With Device Info Tests ---

func TestCov90_GRPC_CreateEAB_WithDeviceInfo(t *testing.T) {
	expiry := time.Now().Add(24 * time.Hour)
	mockTenant := &mockTenantService{
		createEABResp: &admin.CreateEABResponse{
			ID:        "eab-123",
			MACKey:    "mac-key",
			Algorithm: "HS256",
			ExpiresAt: &expiry,
		},
	}
	server := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	resp, err := grpcServer.CreateEAB(context.Background(), &adminv1.CreateEABRequest{
		TenantId:      "test-tenant",
		Purpose:       "account-binding",
		ExpiresInDays: 30,
		DeviceInfo: &adminv1.EABDeviceInfo{
			DeviceId:     "device-1",
			Manufacturer: "ACME",
		},
	})

	require.NoError(t, err)
	assert.Equal(t, "eab-123", resp.Id)
}

func TestCov90_GRPC_CreateEAB_NoExpiry(t *testing.T) {
	mockTenant := &mockTenantService{
		createEABResp: &admin.CreateEABResponse{
			ID:        "eab-123",
			MACKey:    "mac-key",
			Algorithm: "HS256",
			ExpiresAt: nil,
		},
	}
	server := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	resp, err := grpcServer.CreateEAB(context.Background(), &adminv1.CreateEABRequest{
		TenantId: "test-tenant",
		Purpose:  "account-binding",
	})

	require.NoError(t, err)
	assert.Equal(t, "eab-123", resp.Id)
	assert.Nil(t, resp.ExpiresAt)
}

// --- gRPC Unimplemented Service Tests ---

func TestCov90_GRPC_GetEAB_ServiceNotAvailable(t *testing.T) {
	server := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	_, err := grpcServer.GetEAB(context.Background(), &adminv1.GetEABRequest{
		TenantId: "test-tenant",
		Kid:      "eab-123",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestCov90_GRPC_DeleteEAB_ServiceNotAvailable(t *testing.T) {
	server := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	_, err := grpcServer.DeleteEAB(context.Background(), &adminv1.DeleteEABRequest{
		TenantId: "test-tenant",
		Kid:      "eab-123",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestCov90_GRPC_ListEABs_ServiceNotAvailable(t *testing.T) {
	server := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	_, err := grpcServer.ListEABs(context.Background(), &adminv1.ListEABsRequest{
		TenantId: "test-tenant",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

// --- gRPC Success Path Tests with Full Data ---

func TestCov90_GRPC_GetEAB_Success(t *testing.T) {
	now := time.Now()
	usedAt := now.Add(-time.Hour)
	expiresAt := now.Add(24 * time.Hour)

	mockTenant := &mockTenantService{
		eab: &admin.EABInfo{
			ID:        "eab-123",
			TenantID:  "test-tenant",
			Status:    "active",
			Purpose:   "account-binding",
			CreatedAt: now,
			UsedAt:    &usedAt,
			ExpiresAt: &expiresAt,
			DeviceInfo: &admin.EABDeviceInfoDTO{
				DeviceID: "device-1",
			},
		},
	}
	server := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	resp, err := grpcServer.GetEAB(context.Background(), &adminv1.GetEABRequest{
		TenantId: "test-tenant",
		Kid:      "eab-123",
	})

	require.NoError(t, err)
	assert.Equal(t, "eab-123", resp.Id)
	assert.NotNil(t, resp.DeviceInfo)
}

func TestCov90_GRPC_DeleteEAB_Success(t *testing.T) {
	mockTenant := &mockTenantService{}
	server := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	resp, err := grpcServer.DeleteEAB(context.Background(), &adminv1.DeleteEABRequest{
		TenantId: "test-tenant",
		Kid:      "eab-123",
	})

	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestCov90_GRPC_ListEABs_Success(t *testing.T) {
	now := time.Now()
	mockTenant := &mockTenantService{
		eabs: []*admin.EABInfo{
			{
				ID:        "eab-1",
				TenantID:  "test-tenant",
				CreatedAt: now,
			},
			{
				ID:        "eab-2",
				TenantID:  "test-tenant",
				CreatedAt: now,
			},
		},
		pagination: &admin.Pagination{Page: 1, PerPage: 20, Total: 2},
	}
	server := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcServer := server.(*adminServiceServer)

	resp, err := grpcServer.ListEABs(context.Background(), &adminv1.ListEABsRequest{
		TenantId: "test-tenant",
	})

	require.NoError(t, err)
	assert.Len(t, resp.Eabs, 2)
}
