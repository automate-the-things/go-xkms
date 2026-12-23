package compose

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/continuous"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
)

func TestBuildAttestationVerdictStore(t *testing.T) {
	store, err := BuildAttestationVerdictStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	require.NotNil(t, store)

	_, err = BuildAttestationVerdictStore(nil)
	var nilDep *NilDependencyError
	require.ErrorAs(t, err, &nilDep)
	assert.Equal(t, FeatureAttestationVerdicts, nilDep.Feature)

	_, err = BuildAttestationVerdictStore(dao.NewStoreFactory(nil))
	var buildErr *FeatureBuildError
	require.ErrorAs(t, err, &buildErr)
	assert.Equal(t, FeatureAttestationVerdicts, buildErr.Feature)
}

// The composed service reads the verdicts a re-attestation engine's own store
// wrote to the host's database.
func TestBuild_ServesVerdictsAnEngineStored(t *testing.T) {
	daos := testutil.NewMemoryDAOFactory()
	svc := hostdeps.NewService(t)
	st, err := Build(context.Background(), Deps{Service: svc, DAOs: daos})
	require.NoError(t, err)
	st.Wire(svc)

	engineStore, err := continuous.NewStore(continuous.StoreConfig{DAOs: daos})
	require.NoError(t, err)
	at := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	require.NoError(t, engineStore.SaveVerdict(context.Background(), continuous.Verdict{
		Tenant: "acme", DeviceID: "dev-1", Cause: "pcr mismatch", At: at,
	}))

	// Read through the store the service was handed: this test is about
	// which database it is over, not about who may ask.
	require.Same(t, st.AttestationVerdicts, svc.AttestationVerdictStore())
	page, err := svc.AttestationVerdictStore().ListVerdictsNewestFirst(context.Background(), "acme", &continuous.ListVerdictsRequest{DeviceID: "dev-1"})
	require.NoError(t, err)
	require.Len(t, page.Verdicts, 1)
	assert.Equal(t, "pcr mismatch", page.Verdicts[0].Cause)
}
