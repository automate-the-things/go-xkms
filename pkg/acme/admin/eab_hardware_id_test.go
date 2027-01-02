//go:build codec_json

package admin

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// TestTenantAwareAdminService_CreateTenantEAB_KeepsHardwareID proves the
// factory's hardware identity survives the admin API: the JSON request an
// operator sends is stored on the binding endorse-01 evidence is matched
// against, and every read path returns it.
func TestTenantAwareAdminService_CreateTenantEAB_KeepsHardwareID(t *testing.T) {
	logger := slog.Default()
	factory := newMockTenantAwareStorageFactory()
	adminSvc := NewAdminService(nil, nil, logger, "1.0.0")
	adminSvc.storageFactory = &storageTenantAwareWrapper{factory: factory}
	service := &TenantAwareAdminService{
		AdminService: adminSvc,
		qrdbService:  newTestQRDB(t),
		logger:       logger,
		tenantCAs:    make(map[string]*tenantCAEntry),
	}

	body := []byte(`{
		"purpose": "endorse-01",
		"device_info": {
			"device_id": "device-1",
			"ek_public_key_hash": "ab12",
			"hardware_id": "ueid:0102030405"
		}
	}`)
	var req CreateEABRequest
	require.NoError(t, json.Unmarshal(body, &req))

	ctx := context.Background()
	resp, err := service.CreateTenantEAB(ctx, "tenant-1", req)
	require.NoError(t, err)

	dao, err := service.getTenantEABDAO("tenant-1")
	require.NoError(t, err)
	stored, err := dao.Get(ctx, entities.StringToEntityID(resp.ID))
	require.NoError(t, err)
	require.NotNil(t, stored.DeviceInfo)
	require.Equal(t, "ueid:0102030405", stored.DeviceInfo.HardwareID)
	require.Equal(t, "ab12", stored.DeviceInfo.EKPublicKeyHash)

	info, err := service.GetTenantEAB(ctx, "tenant-1", resp.ID)
	require.NoError(t, err)
	require.NotNil(t, info.DeviceInfo)
	require.Equal(t, "ueid:0102030405", info.DeviceInfo.HardwareID)

	list, _, err := service.ListTenantEABs(ctx, "tenant-1", ListEABRequest{})
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "ueid:0102030405", list[0].DeviceInfo.HardwareID)

	out, err := json.Marshal(info)
	require.NoError(t, err)
	require.Contains(t, string(out), `"hardware_id":"ueid:0102030405"`)
}
