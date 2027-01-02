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
	"errors"
	"testing"

	db "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// --- gRPC Role Handler Tests ---

func TestGRPC_CreateTenantRole_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		role: &db.Role{
			ID:          "role-1",
			Name:        "admin",
			TenantID:    "tenant-1",
			Permissions: []string{"read", "write"},
			System:      false,
			CreatedAt:   "2025-01-01T00:00:00Z",
			UpdatedAt:   "2025-01-01T00:00:00Z",
		},
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	resp, err := grpcSrv.CreateTenantRole(context.Background(), &adminv1.CreateTenantRoleRequest{
		TenantId:    "tenant-1",
		Name:        "admin",
		Permissions: []string{"read", "write"},
	})

	require.NoError(t, err)
	assert.Equal(t, "role-1", resp.Id)
	assert.Equal(t, "admin", resp.Name)
	assert.Equal(t, "tenant-1", resp.TenantId)
	assert.Equal(t, []string{"read", "write"}, resp.Permissions)
	assert.False(t, resp.System)
}

func TestGRPC_CreateTenantRole_ServiceNotAvailable(t *testing.T) {
	srv := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.CreateTenantRole(context.Background(), &adminv1.CreateTenantRoleRequest{
		TenantId: "tenant-1",
		Name:     "admin",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestGRPC_CreateTenantRole_Error(t *testing.T) {
	mockTenant := &mockTenantService{
		createRoleErr: errors.New("creation failed"),
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.CreateTenantRole(context.Background(), &adminv1.CreateTenantRoleRequest{
		TenantId: "tenant-1",
		Name:     "admin",
	})

	assert.Error(t, err)
}

func TestGRPC_GetTenantRole_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		role: &db.Role{
			ID:          "role-1",
			Name:        "viewer",
			TenantID:    "tenant-1",
			Permissions: []string{"read"},
			System:      true,
			CreatedAt:   "2025-01-01T00:00:00Z",
		},
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	resp, err := grpcSrv.GetTenantRole(context.Background(), &adminv1.GetTenantRoleRequest{
		TenantId: "tenant-1",
		RoleId:   "role-1",
	})

	require.NoError(t, err)
	assert.Equal(t, "role-1", resp.Id)
	assert.Equal(t, "viewer", resp.Name)
	assert.True(t, resp.System)
}

func TestGRPC_GetTenantRole_ServiceNotAvailable(t *testing.T) {
	srv := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.GetTenantRole(context.Background(), &adminv1.GetTenantRoleRequest{
		TenantId: "tenant-1",
		RoleId:   "role-1",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestGRPC_GetTenantRole_Error(t *testing.T) {
	mockTenant := &mockTenantService{
		getRoleErr: errors.New("not found"),
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.GetTenantRole(context.Background(), &adminv1.GetTenantRoleRequest{
		TenantId: "tenant-1",
		RoleId:   "missing",
	})

	assert.Error(t, err)
}

func TestGRPC_UpdateTenantRole_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		role: &db.Role{
			ID:          "role-1",
			Name:        "updated-role",
			TenantID:    "tenant-1",
			Permissions: []string{"read", "write", "delete"},
			UpdatedAt:   "2025-06-01T00:00:00Z",
		},
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	resp, err := grpcSrv.UpdateTenantRole(context.Background(), &adminv1.UpdateTenantRoleRequest{
		TenantId:    "tenant-1",
		RoleId:      "role-1",
		Name:        "updated-role",
		Permissions: []string{"read", "write", "delete"},
	})

	require.NoError(t, err)
	assert.Equal(t, "updated-role", resp.Name)
	assert.Len(t, resp.Permissions, 3)
}

func TestGRPC_UpdateTenantRole_ServiceNotAvailable(t *testing.T) {
	srv := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.UpdateTenantRole(context.Background(), &adminv1.UpdateTenantRoleRequest{
		TenantId: "tenant-1",
		RoleId:   "role-1",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestGRPC_UpdateTenantRole_Error(t *testing.T) {
	mockTenant := &mockTenantService{
		updateRoleErr: errors.New("update failed"),
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.UpdateTenantRole(context.Background(), &adminv1.UpdateTenantRoleRequest{
		TenantId: "tenant-1",
		RoleId:   "role-1",
	})

	assert.Error(t, err)
}

func TestGRPC_DeleteTenantRole_Success(t *testing.T) {
	mockTenant := &mockTenantService{}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	resp, err := grpcSrv.DeleteTenantRole(context.Background(), &adminv1.DeleteTenantRoleRequest{
		TenantId: "tenant-1",
		RoleId:   "role-1",
	})

	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestGRPC_DeleteTenantRole_ServiceNotAvailable(t *testing.T) {
	srv := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.DeleteTenantRole(context.Background(), &adminv1.DeleteTenantRoleRequest{
		TenantId: "tenant-1",
		RoleId:   "role-1",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestGRPC_DeleteTenantRole_Error(t *testing.T) {
	mockTenant := &mockTenantService{
		deleteRoleErr: errors.New("delete failed"),
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.DeleteTenantRole(context.Background(), &adminv1.DeleteTenantRoleRequest{
		TenantId: "tenant-1",
		RoleId:   "role-1",
	})

	assert.Error(t, err)
}

func TestGRPC_ListTenantRoles_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		roles: &db.ListRolesResponse{
			Roles: []*db.Role{
				{ID: "role-1", Name: "admin", TenantID: "tenant-1", Permissions: []string{"all"}},
				{ID: "role-2", Name: "viewer", TenantID: "tenant-1", Permissions: []string{"read"}},
			},
			Total:   2,
			HasMore: false,
		},
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	resp, err := grpcSrv.ListTenantRoles(context.Background(), &adminv1.ListTenantRolesRequest{
		TenantId: "tenant-1",
		Page:     1,
		PageSize: 20,
	})

	require.NoError(t, err)
	assert.Len(t, resp.Roles, 2)
	assert.Equal(t, int32(2), resp.Total)
	assert.False(t, resp.HasMore)
	assert.Equal(t, "admin", resp.Roles[0].Name)
	assert.Equal(t, "viewer", resp.Roles[1].Name)
}

func TestGRPC_ListTenantRoles_ServiceNotAvailable(t *testing.T) {
	srv := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.ListTenantRoles(context.Background(), &adminv1.ListTenantRolesRequest{
		TenantId: "tenant-1",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestGRPC_ListTenantRoles_Error(t *testing.T) {
	mockTenant := &mockTenantService{
		listRolesErr: errors.New("list failed"),
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.ListTenantRoles(context.Background(), &adminv1.ListTenantRolesRequest{
		TenantId: "tenant-1",
	})

	assert.Error(t, err)
}

// --- Conversion Function Tests ---

func TestConvertDBRoleToProto_Success(t *testing.T) {
	role := &db.Role{
		ID:          "role-1",
		Name:        "admin",
		TenantID:    "tenant-1",
		Permissions: []string{"read", "write"},
		System:      true,
		CreatedAt:   "2025-01-01T00:00:00Z",
		UpdatedAt:   "2025-06-01T00:00:00Z",
	}

	result := convertDBRoleToProto(role)

	require.NotNil(t, result)
	assert.Equal(t, "role-1", result.Id)
	assert.Equal(t, "admin", result.Name)
	assert.Equal(t, "tenant-1", result.TenantId)
	assert.Equal(t, []string{"read", "write"}, result.Permissions)
	assert.True(t, result.System)
	assert.Equal(t, "2025-01-01T00:00:00Z", result.CreatedAt)
	assert.Equal(t, "2025-06-01T00:00:00Z", result.UpdatedAt)
}

func TestConvertDBRoleToProto_Nil(t *testing.T) {
	result := convertDBRoleToProto(nil)
	assert.Nil(t, result)
}
