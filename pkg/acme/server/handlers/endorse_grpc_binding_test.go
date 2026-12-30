//go:build codec_json

// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	adminserver "github.com/jeremyhahn/go-xkms/pkg/acme/api/server"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// newGRPCAdmin serves the admin API over gRPC on a socket and returns its
// client with the store the service writes to.
func newGRPCAdmin(t *testing.T) (adminv1.AdminServiceClient, *acmeobjstore.TenantAwareFactory) {
	t.Helper()
	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	factory, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)
	logger := slog.New(slog.DiscardHandler)
	service, err := admin.NewTenantAwareAdminService(nil, factory, nil, logger, "test", nil)
	require.NoError(t, err)

	// A test's own temporary directory can be too long for a socket path.
	dir, err := os.MkdirTemp("", "adm")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	socket := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := grpc.NewServer()
	adminv1.RegisterAdminServiceServer(server, adminserver.NewAdminServiceServer(service, service, logger))
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		assert.NoError(t, <-served)
	})

	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	return adminv1.NewAdminServiceClient(conn), factory
}

// A binding created over gRPC names the device's hardware, so endorse-01
// accepts that device's evidence against it.
func TestEndorse_EvidenceMatchesABindingCreatedOverGRPC(t *testing.T) {
	const tenantID = "tenant-evidence"
	ctx := context.Background()
	setup := newEndorseEvidenceSetup(t, true)
	client, factory := newGRPCAdmin(t)

	created, err := client.CreateEAB(ctx, &adminv1.CreateEABRequest{
		TenantId: tenantID,
		Purpose:  entities.EABPurposeEndorse01,
		DeviceInfo: &adminv1.EABDeviceInfo{
			EkPublicKeyHash: hashOf(setup.identifier),
			HardwareId:      evidenceHardwareID,
		},
	})
	require.NoError(t, err)
	read, err := client.GetEAB(ctx, &adminv1.GetEABRequest{TenantId: tenantID, Kid: created.GetId()})
	require.NoError(t, err)
	assert.Equal(t, evidenceHardwareID, read.GetDeviceInfo().GetHardwareId())

	tenantStore, err := factory.ForTenant(tenantID)
	require.NoError(t, err)
	createdDAO, err := tenantStore.ExternalAccountBindingDAO()
	require.NoError(t, err)
	stored, err := createdDAO.Get(ctx, entities.StringToEntityID(created.GetId()))
	require.NoError(t, err)

	// The account is bound to what the gRPC call stored.
	eabDAO, err := setup.service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)
	binding, err := eabDAO.Get(ctx, entities.StringToEntityID("endorse-kid"))
	require.NoError(t, err)
	binding.DeviceInfo = stored.DeviceInfo
	require.NoError(t, eabDAO.Save(ctx, binding))

	resp, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, common.StatusValid, challenge.Status)
}
