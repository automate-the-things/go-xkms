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
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// genSecret generates an AES key named keyID in tenant, exportable or not.
func genSecret(t *testing.T, svc *XKMSService, tenant, keyID string, exportable bool) {
	t.Helper()
	_, err := svc.GenerateKey(ctxFor(tenant), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: keyID, KeyType: "secret", Algorithm: "aes-256-gcm",
		Exportable: exportable, TenantID: tenant,
	})
	require.NoError(t, err)
}

// TestKeyUseHelpers_ExportAndCopyUseTheAdmittedTenantsKey checks that the
// ExportKey and CopyKey helpers export the key the gate admitted, in the
// caller's tenant, and never another tenant's key of the same name: in each
// pair only one tenant's key is exportable, and only that tenant's call
// succeeds.
func TestKeyUseHelpers_ExportAndCopyUseTheAdmittedTenantsKey(t *testing.T) {
	svc := setupDeriveService(t)
	// In "dup-a" only tenant-a's key is exportable; in "dup-b" only the
	// untenanted key is.
	genSecret(t, svc, "tenant-a", "dup-a", true)
	genSecret(t, svc, "", "dup-a", false)
	genSecret(t, svc, "", "dup-b", true)
	genSecret(t, svc, "tenant-a", "dup-b", false)

	export := func(tenant, keyID string) error {
		_, err := ExportKey(ctxFor(tenant), "software:::"+keyID, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
		return err
	}
	n := 0
	copyKey := func(tenant, keyID string) error {
		n++
		return CopyKey(ctxFor(tenant), "software:::"+keyID, "software", &types.KeyAttributes{
			CN: keyID + "-copy-" + string(rune('a'+n)), KeyType: backend.KEY_TYPE_SECRET, StoreType: backend.STORE_SW,
			SymmetricAlgorithm: types.SymmetricAES256GCM, Exportable: true,
		})
	}
	for name, use := range map[string]func(tenant, keyID string) error{"export": export, "copy": copyKey} {
		assert.NoError(t, use("tenant-a", "dup-a"), "%s: tenant-a's own exportable key", name)
		assert.ErrorIs(t, use("", "dup-a"), backend.ErrKeyNotExportable, "%s: the untenanted key is not exportable", name)
		assert.NoError(t, use("", "dup-b"), "%s: the untenanted exportable key", name)
		assert.ErrorIs(t, use("tenant-a", "dup-b"), backend.ErrKeyNotExportable, "%s: tenant-a's key is not exportable", name)
	}
}
