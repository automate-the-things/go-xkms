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
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// forgedQuote is a quote request the appraiser judges without any stored
// reference value: its PCR index is outside the bank, a forged quote.
func forgedQuote(t *testing.T) *appraisal.AppraiseQuoteRequest {
	t.Helper()
	root, err := appraisaltest.NewAuthority("ak root")
	require.NoError(t, err)
	ak, err := appraisaltest.IssueAttestationKey(root, true)
	require.NoError(t, err)
	return &appraisal.AppraiseQuoteRequest{
		AKCertificatePEM: ak.CertificatePEM(),
		Quote:            []byte("attest"),
		Signature:        []byte("signature"),
		Nonce:            []byte("nonce"),
		PCRs:             map[uint32][]byte{99: make([]byte, 32)},
	}
}

// The composition hands Deps.ResultIssuer to the appraiser it builds: every
// appraisal then carries the Verifier's signed per-layer results.
func TestBuild_AttestationAppraiserIssuesSignedResults(t *testing.T) {
	// local-keygen-ok: stands in for the Verifier's configured result-signing key.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sig := cryptoagility.Name(types.SigECDSAWithSHA256)
	issuer, err := results.NewIssuer("xkms-verifier", key, sig)
	require.NoError(t, err)

	svc := hostdeps.NewService(t)
	deps := fullDeps(t, svc)
	deps.ResultIssuer = issuer
	st, err := Build(context.Background(), deps)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.NotNil(t, st.AttestationAppraiser)

	ar, err := st.AttestationAppraiser.AppraiseQuote(context.Background(), "tenant-a", forgedQuote(t))
	require.NoError(t, err)
	require.False(t, ar.Verified)
	require.NotEmpty(t, ar.Results, "the composed appraiser must issue signed results")
	for _, token := range ar.Results {
		r, err := results.Verify(token, &key.PublicKey, sig, time.Now())
		require.NoError(t, err)
		require.Equal(t, "tenant-a", r.Tenant)
		require.Equal(t, "xkms-verifier", r.Issuer)
	}
}

// Without a ResultIssuer the composed appraiser issues no results.
func TestBuild_AttestationAppraiserWithoutIssuer(t *testing.T) {
	svc := hostdeps.NewService(t)
	st, err := Build(context.Background(), fullDeps(t, svc))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })

	ar, err := st.AttestationAppraiser.AppraiseQuote(context.Background(), "tenant-a", forgedQuote(t))
	require.NoError(t, err)
	require.Nil(t, ar.Results)
}

// The composition wires a results store into the appraiser: every
// appraisal is kept in go-qrdb under its own identifier and read back
// exactly as it was returned.
func TestBuild_ResultsAreStored(t *testing.T) {
	svc := hostdeps.NewService(t)
	st, err := Build(context.Background(), fullDeps(t, svc))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.NotNil(t, st.AttestationAppraiser.Results(), "the composed appraiser must have a results store")

	ctx := context.Background()
	first, err := st.AttestationAppraiser.AppraiseQuote(ctx, "tenant-a", forgedQuote(t))
	require.NoError(t, err)
	second, err := st.AttestationAppraiser.AppraiseQuote(ctx, "tenant-a", forgedQuote(t))
	require.NoError(t, err)
	require.NotEqual(t, first.ID, second.ID)
	require.Equal(t, appraisal.ResultFormatVersion, first.FormatVersion)
	require.Equal(t, appraisal.PlatformClassTPM, first.PlatformClass)

	for _, want := range []*appraisal.AttestationResult{first, second} {
		got, found, err := st.AttestationAppraiser.Results().Get(ctx, "tenant-a", want.ID)
		require.NoError(t, err)
		require.True(t, found, "result %s is not stored", want.ID)
		require.True(t, got.AppraisedAt.Equal(want.AppraisedAt))
		got.AppraisedAt = want.AppraisedAt
		require.Equal(t, want, got)
	}
	_, found, err := st.AttestationAppraiser.Results().Get(ctx, "tenant-b", first.ID)
	require.NoError(t, err)
	require.False(t, found, "another tenant reads the result")
}

// TestBuild_ResultsSystemTenantSpelling: the composed appraiser takes the
// empty tenant as the system tenant, as its endorsement store does, and
// keeps the result where the system tenant reads it back.
func TestBuild_ResultsSystemTenantSpelling(t *testing.T) {
	svc := hostdeps.NewService(t)
	st, err := Build(context.Background(), fullDeps(t, svc))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })

	ctx := context.Background()
	result, err := st.AttestationAppraiser.AppraiseQuote(ctx, "", forgedQuote(t))
	require.NoError(t, err)
	got, found, err := st.AttestationAppraiser.Results().Get(ctx, scope.SystemTenant, result.ID)
	require.NoError(t, err)
	require.True(t, found, "the system tenant does not read the result")
	require.Equal(t, result.ID, got.ID)
}
