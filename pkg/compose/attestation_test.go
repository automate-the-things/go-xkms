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

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The daemon's composition wires an attestation appraiser over the DAO
// factory, so the signing-key service answers instead of ErrNotConfigured.
func TestBuild_WiresTheAttestationAppraiser(t *testing.T) {
	svc := hostdeps.NewService(t)
	st, err := Build(context.Background(), fullDeps(t, svc))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.NotNil(t, st.Attestation)

	st.Wire(svc)
	resp, err := svc.ListSigningKeyBindings(platformCtx())
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

// Without a DAO factory the appraiser is off with a typed reason and the
// signing-key service still answers ErrNotConfigured.
func TestBuild_AttestationOffWithoutDAOs(t *testing.T) {
	svc := hostdeps.NewService(t)
	st, err := Build(context.Background(), Deps{Service: svc})
	require.NoError(t, err)
	assert.Nil(t, st.Attestation)

	st.Wire(svc)
	_, err = svc.ListSigningKeyBindings(platformCtx())
	assert.ErrorIs(t, err, xkms.ErrNotConfigured)
}

func TestDatabases_IncludesAttestation(t *testing.T) {
	assert.Contains(t, Databases(Deps{}), appraisal.DatabaseName)
}
