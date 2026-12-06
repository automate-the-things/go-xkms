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

package compose

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func TestBuildVerdictStore(t *testing.T) {
	store, err := BuildVerdictStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	require.NotNil(t, store)

	_, err = BuildVerdictStore(nil)
	var nilDep *NilDependencyError
	require.ErrorAs(t, err, &nilDep)
	assert.Equal(t, FeatureVerdicts, nilDep.Feature)

	_, err = BuildVerdictStore(dao.NewStoreFactory(nil))
	var buildErr *FeatureBuildError
	require.ErrorAs(t, err, &buildErr)
	assert.Equal(t, FeatureVerdicts, buildErr.Feature)
}

func TestBuild_VerdictsNeedTheDAOFactory(t *testing.T) {
	st, err := Build(context.Background(), Deps{Service: hostdeps.NewService(t)})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	assert.Nil(t, st.Verdicts)
	assert.Contains(t, reasonsFor(st, FeatureVerdicts), "verdict DAO factory")

	full, err := Build(context.Background(), fullDeps(t, hostdeps.NewService(t)))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, full.Close()) })
	assert.NotNil(t, full.Verdicts)
}

// A verdict database the root could not open disables only the verdict
// store: key versions, key policies and trust roots still build on DAOs.
func TestBuild_MissingVerdictDatabaseDisablesOnlyVerdicts(t *testing.T) {
	deps := fullDeps(t, hostdeps.NewService(t))
	deps.VerdictDAOs = nil
	st, err := Build(context.Background(), deps)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })

	assert.Nil(t, st.Verdicts)
	assert.Contains(t, reasonsFor(st, FeatureVerdicts), "verdict DAO factory")
	assert.NotNil(t, st.KeyVersions)
	assert.NotNil(t, st.KeyPolicies)
	assert.NotNil(t, st.TrustRoots)
	assert.Empty(t, reasonsFor(st, FeatureKeyVersions))
}

func TestWire_InstallsStoredVerdictsWithoutEngine(t *testing.T) {
	svc := hostdeps.NewService(t)
	req := &transport.AttestationVerdictRequest{DeviceID: "dev-1"}

	_, err := svc.ReattestDevice(platformCtx(), req)
	require.ErrorIs(t, err, xkms.ErrNotConfigured)

	st, err := Build(context.Background(), fullDeps(t, svc))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	st.Wire(svc)

	assert.False(t, svc.SetDefaultContinuousAttestation(st.Verdicts), "Wire did not install the composed store")

	_, err = svc.ReattestDevice(platformCtx(), req)
	assert.ErrorIs(t, err, xkms.ErrNotConfigured)
}
