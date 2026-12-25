package mcp

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestKeyDeletionTools_ScheduleThenCancel schedules a deletion over MCP, reads
// the deletion date back from the metadata, then cancels it.
func TestKeyDeletionTools_ScheduleThenCancel(t *testing.T) {
	server, _ := createKeyManagementServer(t)
	window := int64(8 * 24 * time.Hour / time.Second)

	before := time.Now().Unix()
	raw, err := invokeAs(t, server, "", "xkms.scheduleKeyDeletion", transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: window})
	require.NoError(t, err)
	var scheduled transport.KeyDeletionResponse
	require.NoError(t, json.Unmarshal(raw, &scheduled))
	assert.Equal(t, "signer", scheduled.KeyID)
	assert.Equal(t, transport.KeyStatusPendingDeletion, scheduled.Status)
	assert.GreaterOrEqual(t, scheduled.DeletionDate, before+window)

	raw, err = invokeAs(t, server, "", "xkms.getKeyMetadata", transport.KeyManagementRequest{Backend: "software", KeyID: "signer"})
	require.NoError(t, err)
	var meta transport.KeyMetadataResponse
	require.NoError(t, json.Unmarshal(raw, &meta))
	require.NotNil(t, meta.Metadata)
	assert.Equal(t, transport.KeyStatusPendingDeletion, meta.Metadata.Status)

	raw, err = invokeAs(t, server, "", "xkms.cancelKeyDeletion", transport.KeyManagementRequest{Backend: "software", KeyID: "signer"})
	require.NoError(t, err)
	var cancelled transport.KeyDeletionResponse
	require.NoError(t, json.Unmarshal(raw, &cancelled))
	assert.Equal(t, transport.KeyStatusEnabled, cancelled.Status)
	assert.Zero(t, cancelled.DeletionDate)
}

// TestKeyDeletionTools_Refusals maps refused schedules and cancels to client
// errors, and a missing policy store to service unavailable.
func TestKeyDeletionTools_Refusals(t *testing.T) {
	server, svc := createKeyManagementServer(t)

	tests := []struct {
		name, method string
		params       any
	}{
		{"window below minimum", "xkms.scheduleKeyDeletion", transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer", WindowSeconds: 3600}},
		{"cancel without schedule", "xkms.cancelKeyDeletion", transport.KeyManagementRequest{Backend: "software", KeyID: "signer"}},
		{"missing key", "xkms.scheduleKeyDeletion", transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "ghost"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := invokeAs(t, server, "", tt.method, tt.params)
			require.Error(t, err)
			code, message := ClientError(err)
			assert.NotEqual(t, ErrCodeMethodNotFound, code, message)
			assert.NotEmpty(t, message)
		})
	}

	svc.SetKeyPolicyStore(nil)
	for _, method := range []string{"xkms.scheduleKeyDeletion", "xkms.cancelKeyDeletion"} {
		_, err := invokeAs(t, server, "", method, transport.ScheduleKeyDeletionRequest{Backend: "software", KeyID: "signer"})
		require.Error(t, err)
		code, message := ClientError(err)
		assert.Equal(t, ErrCodeServiceUnavailable, code, message)
	}
}
