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

package xkms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
)

// TestDeletionProtection_PIVRegenerateRefused proves that generating into an
// occupied PIV slot, which deletes the slot's old key, honours that key's
// deletion protection: the regeneration is refused and the old key stays
// until the protection is cleared.
func TestDeletionProtection_PIVRegenerateRefused(t *testing.T) {
	ResetPIV()
	require.NoError(t, InitializePIV(&PIVManagerConfig{}))
	t.Cleanup(ResetPIV)
	svc := keyManagementService(t)
	// Clearing protection is audited, so the service needs a sink.
	svc.SetAuditLogger(&audittest.Recorder{})
	t.Cleanup(func() { svc.SetAuditLogger(nil) })
	require.NoError(t, svc.InitPIVBackendResolver())
	ctx := ctxFor("")
	const slotKey = "piv-9a"
	on, off := true, false

	generate := func() ([]byte, error) {
		resp, err := svc.GeneratePIVKey(ctx, &transport.GeneratePIVKeyRequest{
			Backend: "software", Slot: "9a", Algorithm: "ecdsap256", OutputFormat: PIVOutputPublicKey,
		})
		if err != nil {
			return nil, err
		}
		return resp.PublicKey, nil
	}
	stored := func() []byte {
		resp, err := svc.GetPublicKey(ctx, &transport.GetPublicKeyRequest{Backend: "software", KeyID: slotKey})
		require.NoError(t, err)
		return resp.PublicKey
	}

	first, err := generate()
	require.NoError(t, err)
	before := stored()
	require.True(t, protect(t, svc, slotKey, &on).DeletionProtection)

	_, err = generate()
	require.ErrorIs(t, err, ErrKeyDeletionProtected)
	var protected *KeyDeletionProtectedError
	require.ErrorAs(t, err, &protected)
	assert.Equal(t, slotKey, protected.KeyID)
	assert.Equal(t, before, stored(), "the refused regeneration leaves the slot's key in place")

	require.False(t, protect(t, svc, slotKey, &off).DeletionProtection)
	second, err := generate()
	require.NoError(t, err)
	assert.NotEqual(t, first, second, "the slot holds a new key")
	assert.NotEqual(t, before, stored(), "the old key is replaced")
}
