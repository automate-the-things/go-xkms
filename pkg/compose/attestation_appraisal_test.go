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
	"crypto/ecdsa"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/releasesigningtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// The daemon's composition, not a hand-installed Appraiser, serves the
// signing-key verbs: with a DAO factory Build composes the attestation
// appraiser over the Service's keys, and Wire installs it.
func TestBuild_AppraiserResolvesTheReleaseKey(t *testing.T) {
	f := releasesigningtest.New(t, releasesigningtest.Tenant, releasesigningtest.SignPermission)
	svc := f.Service
	svc.SetAttestationAppraiser(nil)

	deps := Deps{Service: svc, DAOs: daotestutil.NewGuardedMemoryDAOFactory(t)}
	assert.Contains(t, Databases(deps), appraisal.DatabaseName)
	st, err := Build(context.Background(), deps)
	require.NoError(t, err)
	require.NotNil(t, st.AttestationAppraiser)
	st.Wire(svc)

	ctx := releasesigningtest.Context(releasesigningtest.Tenant)
	signer, err := svc.RepositorySigner(ctx, releasesigningtest.Repository)
	require.NoError(t, err)
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, pub.Equal(f.ReleaseKey), "the composed appraiser resolves the tenant's release key")

	resp, err := svc.SignReleaseCoRIM(ctx, releasesigningtest.Request(releasesigningtest.UnsignedCoRIM(t)))
	require.NoError(t, err)
	require.NotNil(t, resp)

	// Without a DAO factory the feature is off, with its reason recorded.
	off, err := Build(context.Background(), Deps{Service: svc})
	require.NoError(t, err)
	assert.Nil(t, off.AttestationAppraiser)
	var disabled *FeatureDisabledError
	found := false
	for _, e := range off.Disabled {
		if errors.As(e, &disabled) && disabled.Feature == FeatureAttestationAppraisal {
			found = true
		}
	}
	assert.True(t, found, "the appraiser's reason for being off is recorded")
}

// A trust-root store that does not open keeps the composed appraiser off,
// though its own database opens: an appraiser without the platform store
// would take every withdrawn root as trusted (SPEC trust-roots).
func TestBuild_AppraiserOffWhenTrustRootStoreFails(t *testing.T) {
	svc := releasesigningtest.New(t, releasesigningtest.Tenant, releasesigningtest.SignPermission).Service
	svc.SetAttestationAppraiser(nil)
	kv := qrdbsdk.NewMemoryKVStore()
	daos := qrdbsdk.NewDAOFactoryWithConfig(&qrdbsdk.DAOFactoryConfig{
		KVStoreProvider: func(uint64) qrdbsdk.KVStore { return kv },
		PartitionedProvider: func(database string, _ uint64) qrdbsdk.KVStore {
			if database == truststore.DatabaseName {
				return nil
			}
			return kv
		},
	})
	_, err := BuildAttestationAppraiser(daos, svc, nil)
	require.NoError(t, err, "the appraisal database itself opens")

	st, err := Build(context.Background(), Deps{Service: svc, DAOs: daos})
	require.NoError(t, err)
	assert.Nil(t, st.TrustRoots)
	assert.Nil(t, st.AttestationAppraiser, "no appraiser is composed without its trust-root store")
	var disabled *FeatureDisabledError
	found := false
	for _, e := range st.Disabled {
		if errors.As(e, &disabled) && disabled.Feature == FeatureAttestationAppraisal {
			found = true
			assert.Equal(t, "platform trust-root store", disabled.Missing)
		}
	}
	assert.True(t, found, "the appraiser's reason for being off is recorded")
}

// The composed appraiser enforces the service's signature policies itself, for
// a caller that holds it without the service in front: policies that cannot be
// read refuse reference values.
func TestBuildAttestationAppraiser_ReadsTheServicesSignaturePolicies(t *testing.T) {
	svc := releasesigningtest.New(t, releasesigningtest.Tenant, releasesigningtest.SignPermission).Service
	appraiser, err := BuildAttestationAppraiser(daotestutil.NewGuardedMemoryDAOFactory(t), svc, nil)
	require.NoError(t, err)
	ctx := releasesigningtest.Context(releasesigningtest.Tenant)
	signed, err := svc.SignReleaseCoRIM(ctx, releasesigningtest.Request(releasesigningtest.UnsignedCoRIM(t)))
	require.NoError(t, err)
	req := &appraisal.PutReferenceValuesRequest{Name: "release", Repository: releasesigningtest.Repository, SignedCoRIM: signed.SignedCoRIM}
	_, err = appraiser.PutReferenceValues(ctx, releasesigningtest.Tenant, req)
	require.NoError(t, err)

	svc.SetCryptoPolicyStoreFailed(errors.New("policy store down"))
	_, err = appraiser.PutReferenceValues(ctx, releasesigningtest.Tenant, req)
	require.ErrorIs(t, err, xkms.ErrNotConfigured)
}

// An appraiser the host installed with SetAttestationAppraiser before the
// composition ran stays installed: a repository binding made through it
// still resolves after Wire.
func TestWire_KeepsAnExplicitlySetAppraiser(t *testing.T) {
	f := releasesigningtest.New(t, releasesigningtest.Tenant, releasesigningtest.SignPermission)
	svc := f.Service
	installed := svc.AttestationAppraiser()
	require.NotNil(t, installed)

	st, err := Build(context.Background(), Deps{Service: svc, DAOs: daotestutil.NewGuardedMemoryDAOFactory(t)})
	require.NoError(t, err)
	require.NotNil(t, st.AttestationAppraiser)
	st.Wire(svc)

	assert.Same(t, installed, svc.AttestationAppraiser())
	ctx := releasesigningtest.Context(releasesigningtest.Tenant)
	signer, err := svc.RepositorySigner(ctx, releasesigningtest.Repository)
	require.NoError(t, err, "the binding made before the composition still resolves")
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, pub.Equal(f.ReleaseKey))
}
