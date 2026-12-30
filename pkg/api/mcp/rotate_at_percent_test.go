// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// storedSafety returns the usage limits the policy store holds for the key
// "aead" of createKeyManagementServer.
func storedSafety(t *testing.T, svc *xkms.XKMSService) *keypolicy.Safety {
	t.Helper()
	rec, found, err := svc.KeyPolicyStore().Load(context.Background(), "", "software", "aead")
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, rec.Safety)
	return rec.Safety
}

// TestRotateAtPercentMCP_Stored proves rotate_at_percent set together with
// the limits reaches the key's stored limits unchanged, from the typed
// request and from plain JSON params.
func TestRotateAtPercentMCP_Stored(t *testing.T) {
	server, svc := createKeyManagementServer(t)

	_, err := invokeAs(t, server, "", "xkms.setKeySafety", transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 100, MaxBytes: 4096, WarningPercent: 70, RotateAtPercent: 90})
	require.NoError(t, err)
	assert.Equal(t, &keypolicy.Safety{MaxOperations: 100, MaxBytes: 4096, WarningPercent: 70, RotateAtPercent: 90}, storedSafety(t, svc))

	for _, tt := range []struct {
		name, params string
		want         int32
	}{
		{"lowest", `{"backend":"software","key_id":"aead","max_operations":100,"rotate_at_percent":1}`, 1},
		{"highest", `{"backend":"software","key_id":"aead","max_operations":100,"rotate_at_percent":100}`, 100},
		{"absent", `{"backend":"software","key_id":"aead","max_operations":100}`, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := invokeAs(t, server, "", "xkms.setKeySafety", json.RawMessage(tt.params))
			require.NoError(t, err)
			assert.Equal(t, &keypolicy.Safety{MaxOperations: 100, RotateAtPercent: tt.want}, storedSafety(t, svc))
		})
	}
}

// TestRotateAtPercentMCP_OutOfRange proves a rotate_at_percent outside 0 to
// 100 is refused with the code of another bad limit, names the field and
// leaves the stored limits as they were.
func TestRotateAtPercentMCP_OutOfRange(t *testing.T) {
	server, svc := createKeyManagementServer(t)
	_, err := invokeAs(t, server, "", "xkms.setKeySafety", transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 100, RotateAtPercent: 90})
	require.NoError(t, err)

	_, err = invokeAs(t, server, "", "xkms.setKeySafety", transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 50, WarningPercent: 101})
	require.Error(t, err)
	badLimit, message := ClientError(err)
	require.Equal(t, ErrCodeInvalidParams, badLimit, message)

	for name, percent := range map[string]int32{"over 100": 101, "negative": -1} {
		t.Run(name, func(t *testing.T) {
			_, err := invokeAs(t, server, "", "xkms.setKeySafety", transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 50, RotateAtPercent: percent})
			require.Error(t, err)
			code, message := ClientError(err)
			assert.Equal(t, badLimit, code, message)
			assert.Contains(t, message, "rotate_at_percent")
			assert.Equal(t, &keypolicy.Safety{MaxOperations: 100, RotateAtPercent: 90}, storedSafety(t, svc))
		})
	}
}
