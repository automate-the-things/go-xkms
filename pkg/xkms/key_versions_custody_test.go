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
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestNextVersionAttributes_Custody requires the next version of a TLS key to
// be asked for in external custody, whatever the listing reports, and that of
// any other key in the custody of its current version (go-xkms#3061).
func TestNextVersionAttributes_Custody(t *testing.T) {
	shared := setupDeriveService(t).backends["software"]
	svc := schedulerService(t, shared)
	for name, tc := range map[string]struct {
		keyType       types.KeyType
		current, want types.KeyCustodyMode
	}{
		"tls":              {keyType: types.KeyTypeTLS, want: types.KeyCustodyModeExternal},
		"signing":          {keyType: types.KeyTypeSigning},
		"signing-external": {keyType: types.KeyTypeSigning, current: types.KeyCustodyModeExternal, want: types.KeyCustodyModeExternal},
	} {
		t.Run(name, func(t *testing.T) {
			cur := &types.KeyAttributes{CN: name, KeyType: tc.keyType, StoreType: shared.Type(), KeyAlgorithm: x509.Ed25519}
			_, err := shared.GenerateEd25519(t.Context(), cur)
			require.NoError(t, err)
			cur.Custody = tc.current

			next, err := svc.nextVersionAttributes(t.Context(), shared, "software", cur, name+"--v2")
			require.NoError(t, err)
			require.Equal(t, tc.want, next.Custody)
		})
	}
}
