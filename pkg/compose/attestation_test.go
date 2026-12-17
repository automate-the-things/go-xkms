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
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/stretchr/testify/require"
)

// A self-built host (Build then Wire, as the API module does) registers the
// attestation routes, so the composition must wire their appraiser too: a
// verb answered through the Service is served, never ErrNotConfigured.
func TestBuild_WiresTheAttestationAppraiser(t *testing.T) {
	svc := hostdeps.NewService(t)
	st, err := Build(context.Background(), fullDeps(t, svc))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.NotNil(t, st.AttestationAppraiser)

	st.Wire(svc)
	require.Same(t, st.AttestationAppraiser, svc.AttestationAppraiser())

	listed, err := svc.ListAttestationEndorsements(platformCtx(), &appraisal.ListEndorsementsRequest{})
	require.NoError(t, err)
	require.Empty(t, listed.Endorsements)
}


// An appraiser that cannot read the platform trust-root store cannot tell
// whether a root was withdrawn: when the trust-root store fails to build,
// the composition leaves the appraiser off rather than serving one that
// consults no withdrawals.
func TestBuild_AppraiserNeedsTheTrustRootStore(t *testing.T) {
	svc := hostdeps.NewService(t)
	deps := fullDeps(t, svc)
	kv := qrdbsdk.NewMemoryKVStore()
	deps.DAOs = qrdbsdk.NewDAOFactoryWithConfig(&qrdbsdk.DAOFactoryConfig{
		KVStoreProvider: func(uint64) qrdbsdk.KVStore { return kv },
		PartitionedProvider: func(database string, _ uint64) qrdbsdk.KVStore {
			if database == truststore.DatabaseName {
				return nil
			}
			return kv
		},
	})
	st, err := Build(context.Background(), deps)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	require.Nil(t, st.TrustRoots, "the trust-root database is not served")
	require.Nil(t, st.AttestationAppraiser, "an appraiser was composed without its trust-root store")
	var off bool
	for _, reason := range st.Disabled {
		var disabled *FeatureDisabledError
		if errors.As(reason, &disabled) && disabled.Feature == FeatureAttestationAppraisal {
			off = true
		}
	}
	require.True(t, off, "the appraiser's reason is recorded: %v", st.Disabled)
}
