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

package ca

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// Load checks the stored endorsement intermediate certificate against the
// root and the endorsement constraints before it adopts the intermediate's
// key: a certificate invalid for this hierarchy is refused and the cloud
// key keeps no owner (go-xkms#3292 review round 9).
func TestLoad_EndorsementCertificateCheckedBeforeAdoption(t *testing.T) {
	ctx := context.Background()
	keys := storage.NewMemory()
	sw, err := software.NewBackend(&software.Config{KeyStorage: keys})
	require.NoError(t, err)
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	cfg := defaultEndorsementTestConfig()

	newCA := func(t *testing.T, provider types.KeyProvider) *CA {
		t.Helper()
		backend, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.NewMemory()})
		require.NoError(t, err)
		return &CA{
			config:           cfg,
			keyStore:         backend,
			keystoreMap:      map[types.StoreType]xkms.Backend{types.StoreSoftware: backend},
			certStore:        cs,
			revocationStore:  storage.NewMemory(),
			unloggedIssuance: true,
			revocations:      make(map[string]*RevocationInfo),
			serialGen:        NewSerialGenerator(NewMemoryStorage()),
			profiles:         NewDefaultProfileRegistry(),
		}
	}
	require.NoError(t, newCA(t, sw).Init(ctx))

	identity := cfg.EndorsementIdentity()
	require.NotNil(t, identity)
	cn := identity.Subject.CommonName
	stored, err := cs.GetCertificate(cn)
	require.NoError(t, err)
	planted := newOfflineRoot(t, "Another Root").reissue(t, stored, nil)
	require.NoError(t, cs.StoreCertificate(planted))

	model := &unownedKeyModel{KeyProvider: sw, unowned: map[string]bool{cn: true}}
	err = newCA(t, model).Load(ctx)
	require.ErrorIs(t, err, ErrEndorsementIssuerInvalid)
	assert.True(t, model.isUnowned(cn), "a refused endorsement certificate's key keeps no owner")
	assert.NotContains(t, model.adopted, cn)
}
