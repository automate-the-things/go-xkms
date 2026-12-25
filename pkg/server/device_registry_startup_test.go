package server

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNew_WiresDeviceRegistryIntoService holds that startup builds the
// paired-device registry and wires that same registry into the service's
// device:* verbs, so the verbs and the phone backend act on one registry.
func TestNew_WiresDeviceRegistryIntoService(t *testing.T) {
	srv, err := newServerWithCleanup(t, pebbleMinimalConfig(t))
	require.NoError(t, err)
	require.NotNil(t, srv.xkmsService)

	srv.mu.Lock()
	phoneReg, err := srv.phoneDeviceRegistry()
	srv.mu.Unlock()
	require.NoError(t, err)

	require.NotNil(t, srv.xkmsService.DeviceRegistry(), "startup must wire the device registry")
	assert.Same(t, phoneReg, srv.xkmsService.DeviceRegistry())
}

func TestInitializeDeviceRegistry_DatabaseUnavailable(t *testing.T) {
	s := newNoDatabaseServer(t)

	err := s.initializeDeviceRegistry()
	var scopeErr *datastore.ErrDatabaseScope
	require.ErrorAs(t, err, &scopeErr)
	assert.Nil(t, s.deviceRegistry)
}
