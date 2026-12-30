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

package server

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
)

// recordingCreateTenantService records the CreateTenant request the
// AdminService hands it and, like admin.TenantAwareAdminService, refuses one
// that names no first admin. Every other TenantService method is unset.
type recordingCreateTenantService struct {
	admin.TenantService
	got *admin.CreateTenantRequest
}

func (r *recordingCreateTenantService) CreateTenant(_ context.Context, req admin.CreateTenantRequest) (*admin.TenantInfo, error) {
	r.got = &req
	if strings.TrimSpace(req.AdminUsername) == "" {
		return nil, &admin.FirstAdminRequiredError{TenantID: req.ID, Field: "admin_username"}
	}
	if strings.TrimSpace(req.AdminKeyFingerprint) == "" {
		return nil, &admin.FirstAdminRequiredError{TenantID: req.ID, Field: "admin_key_fingerprint"}
	}
	return &admin.TenantInfo{ID: req.ID, Name: req.Name}, nil
}

// TestAdminServiceCreateTenant_CarriesFirstAdmin proves AdminService.CreateTenant
// over gRPC hands the tenant service the first admin the request names, so a
// gRPC (or derived MCP tool) caller can create a tenant.
func TestAdminServiceCreateTenant_CarriesFirstAdmin(t *testing.T) {
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	rec := &recordingCreateTenantService{}
	srv := NewAdminServiceServer(nil, rec, slog.New(slog.NewTextHandler(io.Discard, nil)))

	got, err := srv.CreateTenant(context.Background(), &adminv1.CreateTenantRequest{
		Id: "acme", Name: "Acme", AdminUsername: "alice", AdminKeyFingerprint: fp,
	})
	require.NoError(t, err)
	require.Equal(t, "acme", got.GetId())
	require.NotNil(t, rec.got)
	require.Equal(t, "alice", rec.got.AdminUsername)
	require.Equal(t, fp, rec.got.AdminKeyFingerprint)
}

// TestAdminServiceCreateTenant_NoFirstAdminIsInvalidArgument proves a gRPC
// create naming no first admin reaches the caller as InvalidArgument.
func TestAdminServiceCreateTenant_NoFirstAdminIsInvalidArgument(t *testing.T) {
	rec := &recordingCreateTenantService{}
	srv := NewAdminServiceServer(nil, rec, slog.New(slog.NewTextHandler(io.Discard, nil)))

	_, err := srv.CreateTenant(context.Background(), &adminv1.CreateTenantRequest{Id: "acme", Name: "Acme"})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "error: %v", err)
}
