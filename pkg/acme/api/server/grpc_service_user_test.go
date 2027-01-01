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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	db "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// --- gRPC User Handler Tests ---

func TestGRPC_CreateTenantUser_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		user: &db.User{
			ID:        1,
			Username:  "alice",
			TenantID:  "tenant-1",
			RoleIDs:   []string{"role-1", "role-2"},
			Lifecycle: string(qrdbsdk.LifecycleActive),
			System:    false,
			CreatedAt: "2025-01-01T00:00:00Z",
			UpdatedAt: "2025-01-01T00:00:00Z",
		},
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	resp, err := grpcSrv.CreateTenantUser(context.Background(), &adminv1.CreateTenantUserRequest{
		TenantId: "tenant-1",
		Username: "alice",
		RoleIds:  []string{"role-1", "role-2"},
	})

	require.NoError(t, err)
	assert.Equal(t, "1", resp.Id)
	assert.Equal(t, "alice", resp.Username)
	assert.Equal(t, "tenant-1", resp.TenantId)
	assert.Equal(t, []string{"role-1", "role-2"}, resp.RoleIds)
	assert.True(t, resp.Enabled)
	assert.False(t, resp.System)
}

func TestGRPC_CreateTenantUser_ServiceNotAvailable(t *testing.T) {
	srv := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.CreateTenantUser(context.Background(), &adminv1.CreateTenantUserRequest{
		TenantId: "tenant-1",
		Username: "alice",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestGRPC_CreateTenantUser_Error(t *testing.T) {
	mockTenant := &mockTenantService{
		createUserErr: errors.New("creation failed"),
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.CreateTenantUser(context.Background(), &adminv1.CreateTenantUserRequest{
		TenantId: "tenant-1",
		Username: "alice",
	})

	assert.Error(t, err)
}

func TestGRPC_GetTenantUser_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		user: &db.User{
			ID:        1,
			Username:  "alice",
			TenantID:  "tenant-1",
			RoleIDs:   []string{"role-1"},
			Lifecycle: string(qrdbsdk.LifecycleActive),
			System:    true,
		},
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	resp, err := grpcSrv.GetTenantUser(context.Background(), &adminv1.GetTenantUserRequest{
		TenantId: "tenant-1",
		UserId:   "user-1",
	})

	require.NoError(t, err)
	assert.Equal(t, "1", resp.Id)
	assert.Equal(t, "alice", resp.Username)
	assert.True(t, resp.System)
}

func TestGRPC_GetTenantUser_ServiceNotAvailable(t *testing.T) {
	srv := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.GetTenantUser(context.Background(), &adminv1.GetTenantUserRequest{
		TenantId: "tenant-1",
		UserId:   "user-1",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestGRPC_GetTenantUser_Error(t *testing.T) {
	mockTenant := &mockTenantService{
		getUserErr: errors.New("not found"),
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.GetTenantUser(context.Background(), &adminv1.GetTenantUserRequest{
		TenantId: "tenant-1",
		UserId:   "missing",
	})

	assert.Error(t, err)
}

func TestGRPC_UpdateTenantUser_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		user: &db.User{
			ID:        1,
			Username:  "alice-updated",
			TenantID:  "tenant-1",
			RoleIDs:   []string{"role-1", "role-3"},
			Lifecycle: string(qrdbsdk.LifecycleActive),
			UpdatedAt: "2025-06-01T00:00:00Z",
		},
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	resp, err := grpcSrv.UpdateTenantUser(context.Background(), &adminv1.UpdateTenantUserRequest{
		TenantId: "tenant-1",
		UserId:   "1",
		Username: "alice-updated",
		RoleIds:  []string{"role-1", "role-3"},
	})

	require.NoError(t, err)
	assert.Equal(t, "alice-updated", resp.Username)
	assert.Len(t, resp.RoleIds, 2)
}

func TestGRPC_UpdateTenantUser_ServiceNotAvailable(t *testing.T) {
	srv := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.UpdateTenantUser(context.Background(), &adminv1.UpdateTenantUserRequest{
		TenantId: "tenant-1",
		UserId:   "1",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestGRPC_UpdateTenantUser_Error(t *testing.T) {
	mockTenant := &mockTenantService{
		updateUserErr: errors.New("update failed"),
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.UpdateTenantUser(context.Background(), &adminv1.UpdateTenantUserRequest{
		TenantId: "tenant-1",
		UserId:   "1",
	})

	assert.Error(t, err)
}

func TestGRPC_DeleteTenantUser_Success(t *testing.T) {
	mockTenant := &mockTenantService{}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	resp, err := grpcSrv.DeleteTenantUser(context.Background(), &adminv1.DeleteTenantUserRequest{
		TenantId: "tenant-1",
		UserId:   "user-1",
	})

	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestGRPC_DeleteTenantUser_ServiceNotAvailable(t *testing.T) {
	srv := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.DeleteTenantUser(context.Background(), &adminv1.DeleteTenantUserRequest{
		TenantId: "tenant-1",
		UserId:   "user-1",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestGRPC_DeleteTenantUser_Error(t *testing.T) {
	mockTenant := &mockTenantService{
		deleteUserErr: errors.New("delete failed"),
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.DeleteTenantUser(context.Background(), &adminv1.DeleteTenantUserRequest{
		TenantId: "tenant-1",
		UserId:   "user-1",
	})

	assert.Error(t, err)
}

func TestGRPC_ListTenantUsers_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		users: &db.ListUsersResponse{
			Users: []*db.User{
				{ID: 1, Username: "alice", TenantID: "tenant-1", Lifecycle: string(qrdbsdk.LifecycleActive)},
				{ID: 2, Username: "bob", TenantID: "tenant-1", Lifecycle: string(qrdbsdk.LifecycleDisabled)},
			},
			Total:   2,
			HasMore: true,
		},
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	resp, err := grpcSrv.ListTenantUsers(context.Background(), &adminv1.ListTenantUsersRequest{
		TenantId: "tenant-1",
		Page:     1,
		PageSize: 2,
	})

	require.NoError(t, err)
	assert.Len(t, resp.Users, 2)
	assert.Equal(t, int32(2), resp.Total)
	assert.True(t, resp.HasMore)
	assert.Equal(t, "alice", resp.Users[0].Username)
	assert.True(t, resp.Users[0].Enabled)
	assert.Equal(t, "bob", resp.Users[1].Username)
	assert.False(t, resp.Users[1].Enabled)
}

func TestGRPC_ListTenantUsers_ServiceNotAvailable(t *testing.T) {
	srv := NewAdminServiceServer(&mockAdminService{}, nil, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.ListTenantUsers(context.Background(), &adminv1.ListTenantUsersRequest{
		TenantId: "tenant-1",
	})

	assert.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unimplemented, st.Code())
}

func TestGRPC_ListTenantUsers_Error(t *testing.T) {
	mockTenant := &mockTenantService{
		listUsersErr: errors.New("list failed"),
	}
	srv := NewAdminServiceServer(&mockAdminService{}, mockTenant, newTestLogger())
	grpcSrv := srv.(*adminServiceServer)

	_, err := grpcSrv.ListTenantUsers(context.Background(), &adminv1.ListTenantUsersRequest{
		TenantId: "tenant-1",
	})

	assert.Error(t, err)
}

// --- Conversion Function Tests ---

func TestConvertDBUserToProto_Success(t *testing.T) {
	user := &db.User{
		ID:        1,
		Username:  "alice",
		TenantID:  "tenant-1",
		RoleIDs:   []string{"role-1", "role-2"},
		Lifecycle: string(qrdbsdk.LifecycleActive),
		System:    false,
		CreatedAt: "2025-01-01T00:00:00Z",
		UpdatedAt: "2025-06-01T00:00:00Z",
	}

	result := convertDBUserToProto(user)

	require.NotNil(t, result)
	assert.Equal(t, "1", result.Id)
	assert.Equal(t, "alice", result.Username)
	assert.Equal(t, "tenant-1", result.TenantId)
	assert.Equal(t, []string{"role-1", "role-2"}, result.RoleIds)
	assert.True(t, result.Enabled)
	assert.False(t, result.System)
	assert.Equal(t, "2025-01-01T00:00:00Z", result.CreatedAt)
	assert.Equal(t, "2025-06-01T00:00:00Z", result.UpdatedAt)
}

func TestConvertDBUserToProto_Nil(t *testing.T) {
	result := convertDBUserToProto(nil)
	assert.Nil(t, result)
}
