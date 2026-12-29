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

package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestEnsureTLSServerCert_ClaimsTheKeyName requires the server to make its
// TLS key as one that has to be found by its name again, whatever the custody
// of the CA's key: a provider that treats the name as optional would leave a
// key nothing finds after a wipe (go-xkms#3061).
func TestEnsureTLSServerCert_ClaimsTheKeyName(t *testing.T) {
	for _, custody := range []types.KeyCustodyMode{types.KeyCustodyModeLocal, types.KeyCustodyModeExternal} {
		t.Run(string(custody), func(t *testing.T) {
			s, issuer := newRemoteKeyServer(t)
			s.config.CA.Identity[0].Keys[0].Custody = custody
			issuer.backend.key = nil

			require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
			require.Len(t, issuer.backend.created, 1)
			require.True(t, issuer.backend.created[0].Custody.IsExternal())
			require.Equal(t, "test-cn", issuer.backend.created[0].CN)
			requireServes(t, issuer)
		})

		t.Run(string(custody)+", name taken meanwhile", func(t *testing.T) {
			s, issuer := newRemoteKeyServer(t)
			s.config.CA.Identity[0].Keys[0].Custody = custody
			b := issuer.backend
			b.key = nil
			b.createErr = backendpkg.ErrKeyAlreadyExists

			err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
			var op *ErrTLSCertOp
			require.ErrorAs(t, err, &op)
			require.ErrorIs(t, err, backendpkg.ErrKeyAlreadyExists)
			require.Nil(t, issuer.stored, "no certificate is published")
		})
	}
}
