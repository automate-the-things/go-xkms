// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build grpc

package grpc

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	pb "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/api"
	adminserver "github.com/jeremyhahn/go-xkms/pkg/acme/api/server"
)

// storedTenantService answers each read with what the last write asked for.
// Every other TenantService method is unset.
type storedTenantService struct {
	admin.TenantService
	device *admin.EABDeviceInfoDTO
	tenant *admin.TenantInfo
}

func (s *storedTenantService) CreateTenant(_ context.Context, req admin.CreateTenantRequest) (*admin.TenantInfo, error) {
	s.tenant = &admin.TenantInfo{ID: req.ID, Settings: req.Settings}
	return s.tenant, nil
}

func (s *storedTenantService) UpdateTenant(_ context.Context, id string, req admin.UpdateTenantRequest) (*admin.TenantInfo, error) {
	s.tenant = &admin.TenantInfo{ID: id, Settings: req.Settings}
	return s.tenant, nil
}

func (s *storedTenantService) GetTenant(context.Context, string) (*admin.TenantInfo, error) {
	return s.tenant, nil
}

func (s *storedTenantService) CreateTenantEAB(_ context.Context, _ string, req admin.CreateEABRequest) (*admin.CreateEABResponse, error) {
	s.device = req.DeviceInfo
	return &admin.CreateEABResponse{ID: "kid"}, nil
}

func (s *storedTenantService) GetTenantEAB(context.Context, string, string) (*admin.EABInfo, error) {
	return &admin.EABInfo{ID: "kid", DeviceInfo: s.device}, nil
}

// newServedAdapter returns an adapter connected to the admin gRPC server of
// service.
func newServedAdapter(t *testing.T, service admin.TenantService) *Adapter {
	t.Helper()
	// A test's own temporary directory can be too long for a socket path.
	dir, err := os.MkdirTemp("", "adm")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	socket := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := grpc.NewServer()
	pb.RegisterAdminServiceServer(server, adminserver.NewAdminServiceServer(nil, service, slog.New(slog.DiscardHandler)))
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		assert.NoError(t, <-served)
	})
	adapter, err := NewAdapter(&api.AdapterConfig{GRPCUnixPath: socket})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, adapter.Close()) })
	return adapter
}

func TestAdapter_EABKeepsTheHardwareIDThroughTheServer(t *testing.T) {
	service := &storedTenantService{}
	adapter := newServedAdapter(t, service)
	want := &admin.EABDeviceInfoDTO{DeviceID: "device-1", EKPublicKeyHash: "ab12", HardwareID: "ueid:0102030405"}

	_, err := adapter.CreateEAB(context.Background(), "tenant-1", &admin.CreateEABRequest{DeviceInfo: want})
	require.NoError(t, err)
	assert.Equal(t, want, service.device)

	read, err := adapter.GetEAB(context.Background(), "tenant-1", "kid")
	require.NoError(t, err)
	assert.Equal(t, want, read.DeviceInfo)
}

// Left out, the evidence waiver stays left out: it is never sent, stored or
// answered as false.
func TestAdapter_EvidenceWaiverRoundTripsThroughTheServer(t *testing.T) {
	no, yes := false, true
	for name, waive := range map[string]*bool{"omitted": nil, "false": &no, "true": &yes} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			settings := &admin.TenantSettingsInfo{MaxAccounts: 3, WaiveEndorseEvidence: waive}

			service := &storedTenantService{}
			adapter := newServedAdapter(t, service)
			created, err := adapter.CreateTenant(ctx, &admin.CreateTenantRequest{ID: "tenant-1", Settings: settings})
			require.NoError(t, err)
			assert.Equal(t, settings, service.tenant.Settings)
			assert.Equal(t, settings, created.Settings)

			service.tenant = nil
			updated, err := adapter.UpdateTenant(ctx, "tenant-1", &admin.UpdateTenantRequest{Settings: settings})
			require.NoError(t, err)
			assert.Equal(t, settings, service.tenant.Settings)
			assert.Equal(t, settings, updated.Settings)

			read, err := adapter.GetTenant(ctx, "tenant-1")
			require.NoError(t, err)
			assert.Equal(t, settings, read.Settings)
		})
	}
}
