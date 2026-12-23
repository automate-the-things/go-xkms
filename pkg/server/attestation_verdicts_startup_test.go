package server

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNew_WiresAttestationVerdictStoreIntoService holds that startup builds
// the verdict store and hands that same store to the service's verdict verbs.
func TestNew_WiresAttestationVerdictStoreIntoService(t *testing.T) {
	srv, err := newServerWithCleanup(t, pebbleMinimalConfig(t))
	require.NoError(t, err)
	require.NotNil(t, srv.xkmsService)

	require.NotNil(t, srv.attestationVerdicts, "startup must build the verdict store")
	assert.Same(t, srv.attestationVerdicts, srv.xkmsService.AttestationVerdictStore())
}

func TestInitializeAttestationVerdictStore_DatabaseUnavailable(t *testing.T) {
	s := newNoDatabaseServer(t)

	err := s.initializeAttestationVerdictStore()
	var scopeErr *datastore.ErrDatabaseScope
	require.ErrorAs(t, err, &scopeErr)
	assert.Nil(t, s.attestationVerdicts)
}
