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

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
)

// TestBuildCA_RootWithoutIntermediate_FailsAndKeepsRoot (go-xkms#3225): a
// store holding the root but not the configured intermediate is a partly
// stored CA, not an empty store. BuildCA must stop with ca.ErrCAIncomplete
// rather than answer it with Init, and the stored root must be the same
// certificate afterwards.
func TestBuildCA_RootWithoutIntermediate_FailsAndKeepsRoot(t *testing.T) {
	const rootCN = "Compose Partial Root"
	const intermediateCN = "Compose Partial Intermediate"

	// The default hierarchy (root, issuing intermediate, TPM endorsement
	// intermediate) is kept whole by ca.NewFromMultiIdentityConfig.
	cfg := ca.DefaultMultiIdentityCAConfigWithIntermediate()
	cfg.Identity[0].Subject.CommonName = rootCN
	cfg.Identity[1].Subject.CommonName = intermediateCN
	require.Equal(t, 1, cfg.SelectedCA)

	params := CAParams{
		Config:          cfg,
		DAOs:            testutil.NewMemoryDAOFactory(),
		Storage:         memoryStorage(t),
		BackendForStore: backendForStore(hostdeps.NewService(t)),

		UnloggedIssuance: true,
	}
	ctx := context.Background()

	_, err := BuildCA(ctx, params)
	require.NoError(t, err)

	certs, err := certstore.New(&certstore.Config{DAOs: params.DAOs})
	require.NoError(t, err)
	root, err := certs.GetCertificate(rootCN)
	require.NoError(t, err)
	require.NoError(t, certs.DeleteCertificate(intermediateCN))

	built, err := BuildCA(ctx, params)
	require.Error(t, err)
	assert.Nil(t, built)
	assert.ErrorIs(t, err, ca.ErrCAIncomplete)
	assert.NotErrorIs(t, err, ca.ErrCertificateNotFound)
	assert.Contains(t, err.Error(), intermediateCN)

	after, err := certs.GetCertificate(rootCN)
	require.NoError(t, err)
	assert.Equal(t, root.SerialNumber, after.SerialNumber, "BuildCA must not replace the stored root")
	assert.Equal(t, root.Raw, after.Raw)
	_, err = certs.GetCertificate(intermediateCN)
	assert.Error(t, err, "BuildCA must not write the missing intermediate")
}
