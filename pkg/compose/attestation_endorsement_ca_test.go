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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/releasesigningtest"
)

// A CA configuration naming a TPM endorsement identity whose CA did not
// load keeps the composed appraisal off with its error: it never runs
// without the endorsement intermediate it was configured with.
func TestBuild_AppraisalOffWhenConfiguredEndorsementCADidNotLoad(t *testing.T) {
	f := releasesigningtest.New(t, releasesigningtest.Tenant, releasesigningtest.SignPermission)
	svc := f.Service
	svc.SetAttestationAppraiser(nil)

	cfg := &ca.MultiIdentityCAConfig{Identity: []ca.Identity{{Purpose: ca.IdentityPurposeTPMEndorsement}}}
	require.NotNil(t, cfg.EndorsementIdentity())
	// No storage: the CA feature stays off, so no endorsement
	// intermediate loads.
	st, err := Build(context.Background(), Deps{Service: svc, DAOs: daotestutil.NewGuardedMemoryDAOFactory(t), CA: cfg})
	require.NoError(t, err)
	require.Nil(t, st.CA)
	assert.Nil(t, st.AttestationAppraiser, "no appraisal runs without its configured endorsement intermediate")
	found := false
	for _, e := range st.Disabled {
		var failed *FeatureBuildError
		if errors.As(e, &failed) && failed.Feature == FeatureAttestationAppraisal {
			found = true
		}
	}
	assert.True(t, found, "the appraisal is off with an error, %v", st.Disabled)
}
