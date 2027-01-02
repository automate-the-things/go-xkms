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

	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestUseCurrentTLSServerKey_Name requires a tls.server_cn the key-version
// store cannot hold to be used as a key that was never rotated, and every
// other name to follow its record (go-xkms#3061).
func TestUseCurrentTLSServerKey_Name(t *testing.T) {
	start := func(t *testing.T) (*Server, *remoteKeyCA) {
		s, issuer := newRemoteKeyServer(t)
		openInMemoryDatastore(t, s)
		require.NoError(t, s.initializeKeyVersionStore())
		return s, issuer
	}

	t.Run("with a slash", func(t *testing.T) {
		s, issuer := start(t)
		s.config.TLS.ServerCN = "spiffe/test-cn"
		require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
		require.NotNil(t, issuer.stored)
		require.Equal(t, "spiffe/test-cn", s.tlsServerKeyName("spiffe/test-cn"))
	})
	t.Run("with a record", func(t *testing.T) {
		s, issuer := start(t)
		record := keyversion.Implicit("test-cn", string(types.StoreAWSKMS))
		record.Current = 2
		record.Versions = append(record.Versions, keyversion.Version{Number: 2, State: keyversion.StateEnabled})
		require.NoError(t, s.keyVersions.Put(t.Context(), "", record))
		require.NoError(t, s.useCurrentTLSServerKey(issuer, "test-cn", types.StoreAWSKMS))
		require.Equal(t, keyversion.Name("test-cn", 2), s.tlsServerKeyName("test-cn"))
	})
	t.Run("store fails", func(t *testing.T) {
		s, issuer := start(t)
		require.NoError(t, s.datastore.Load().Close())
		err := s.useCurrentTLSServerKey(issuer, "test-cn", types.StoreAWSKMS)
		var storeErr *keyversion.StoreError
		require.ErrorAs(t, err, &storeErr)
	})
}
