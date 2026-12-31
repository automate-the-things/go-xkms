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

package xkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// errPolicyStoreDown is the cause of a policy store that did not open.
var errPolicyStoreDown = errors.New("policy store down")

// referencePolicyScopes writes a reference-value policy allowing one name as
// the operator's and as the tenant's: each alone must be enforced.
func referencePolicyScopes(t *testing.T, svc *XKMSService, tenant string) map[string]func(name cryptoagility.Name) {
	t.Helper()
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	revisions := map[string]uint64{}
	policy := func(names ...cryptoagility.Name) *cryptoagility.Policy {
		return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseReferenceValue, Allowed: names}}}
	}
	operator := func(names ...cryptoagility.Name) {
		rec, err := store.PutOperator(systemCtx(), revisions["operator"], policy(names...))
		require.NoError(t, err)
		revisions["operator"] = rec.Revision
		svc.cryptoPolicyCache.clear()
	}
	tenantOnly := func(names ...cryptoagility.Name) {
		rec, err := store.PutTenant(tenantCtx(tenant), tenant, revisions["tenant"], policy(names...))
		require.NoError(t, err)
		revisions["tenant"] = rec.Revision
		svc.cryptoPolicyCache.clear()
	}
	return map[string]func(name cryptoagility.Name){
		"operator": func(name cryptoagility.Name) { tenantOnly(); operator(name) },
		"tenant":   func(name cryptoagility.Name) { operator(); tenantOnly(name) },
	}
}

// Release signing refuses a CoRIM signature the reference-value policy of the
// operator or of the tenant does not allow, and one whose policies cannot be
// read.
func TestSignReleaseCoRIM_EnforcesTheReferenceValuePolicy(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	req := &SignReleaseCoRIMRequest{Repository: "acme/app", CoRIM: unsignedCoRIM(t)}
	for scope, allow := range referencePolicyScopes(t, svc, "tenant-a") {
		allow("ECDSA-SHA384")
		_, err := svc.SignReleaseCoRIM(ctx, req)
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, scope)

		allow("ECDSA-SHA256")
		_, err = svc.SignReleaseCoRIM(ctx, req)
		require.NoError(t, err, scope)
	}

	svc.SetCryptoPolicyStoreFailed(errPolicyStoreDown)
	_, err := svc.SignReleaseCoRIM(ctx, req)
	require.ErrorIs(t, err, ErrNotConfigured, "a policy that cannot be read refuses")
}

// Admitting reference values under a repository's release key enforces the
// stored policies on the CoRIM's signature.
func TestPutAttestationReferenceValues_RepositoryKeyEnforcesThePolicy(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:sign", "attestation_reference_values:create")
	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)
	signed, err := svc.SignReleaseCoRIM(ctx, &SignReleaseCoRIMRequest{Repository: "acme/app", CoRIM: unsignedCoRIM(t)})
	require.NoError(t, err)
	req := &appraisal.PutReferenceValuesRequest{Name: "release", Repository: "acme/app", SignedCoRIM: signed.SignedCoRIM}
	for scope, allow := range referencePolicyScopes(t, svc, "tenant-a") {
		allow("ECDSA-SHA384")
		_, err = svc.PutAttestationReferenceValues(ctx, req)
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, scope)

		allow("ECDSA-SHA256")
		_, err = svc.PutAttestationReferenceValues(ctx, req)
		require.NoError(t, err, scope)
	}

	svc.SetCryptoPolicyStoreFailed(errPolicyStoreDown)
	_, err = svc.PutAttestationReferenceValues(ctx, req)
	require.ErrorIs(t, err, ErrNotConfigured, "a policy that cannot be read refuses")
}

// Admitting reference values under a tenant's endorsement -- a root the
// CoRIM's certificate chain ends at, or a pinned key -- enforces the stored
// policies, and values admitted before a policy changed are judged again when
// a quote is appraised by them.
func TestPutAttestationReferenceValues_EndorsementEnforcesThePolicy(t *testing.T) {
	ctx := tenantCtx("acme")
	t.Run("root", func(t *testing.T) {
		f := newVerifierFixture(t)
		f.endorse(t, ctx)
		result, err := f.svc.AppraiseAttestationQuote(ctx, f.quoteRequest(t))
		require.NoError(t, err)
		require.True(t, result.Verified)
		for scope, allow := range referencePolicyScopes(t, f.svc, "acme") {
			allow("ECDSA-SHA384")
			requireReferenceRefusal(t, ctx, f.svc, f.corim, scope)
			result, err := f.svc.AppraiseAttestationQuote(ctx, f.quoteRequest(t))
			assert.True(t, err != nil || !result.Verified, "%s: stored values the policy refuses still verified a quote", scope)

			allow("ECDSA-SHA256")
			_, err = f.svc.PutAttestationReferenceValues(ctx, &appraisal.PutReferenceValuesRequest{Name: "golden", SignedCoRIM: f.corim})
			require.NoError(t, err, scope)
			result, err = f.svc.AppraiseAttestationQuote(ctx, f.quoteRequest(t))
			require.NoError(t, err, scope)
			assert.True(t, result.Verified, scope)
		}
		f.svc.SetCryptoPolicyStoreFailed(errPolicyStoreDown)
		_, err = f.svc.PutAttestationReferenceValues(ctx, &appraisal.PutReferenceValuesRequest{Name: "golden", SignedCoRIM: f.corim})
		require.ErrorIs(t, err, ErrNotConfigured, "a policy that cannot be read refuses")
	})
	t.Run("pinned key", func(t *testing.T) {
		f := newVerifierFixture(t)
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		require.NoError(t, err)
		_, err = f.svc.PutAttestationEndorsement(ctx, &appraisal.PutEndorsementRequest{
			Name: "rv-key", Kind: appraisal.EndorsementReferenceSigner,
			PublicKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
		})
		require.NoError(t, err)
		corim, err := appraisaltest.SignCoRIM(f.pcrs, key, nil)
		require.NoError(t, err)
		for scope, allow := range referencePolicyScopes(t, f.svc, "acme") {
			allow("ECDSA-SHA384")
			requireReferenceRefusal(t, ctx, f.svc, corim, scope)
			allow("ECDSA-SHA256")
			_, err = f.svc.PutAttestationReferenceValues(ctx, &appraisal.PutReferenceValuesRequest{Name: "golden", SignedCoRIM: corim})
			require.NoError(t, err, scope)
		}
	})
}

// requireReferenceRefusal requires the service to refuse corim by the policy
// in force.
func requireReferenceRefusal(t *testing.T, ctx context.Context, svc *XKMSService, corim []byte, scope string) {
	t.Helper()
	_, err := svc.PutAttestationReferenceValues(ctx, &appraisal.PutReferenceValuesRequest{Name: "golden", SignedCoRIM: corim})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, scope)
}

// SignaturePolicies answers the named tenant's policies, not the caller's: an
// appraiser that works in the background has no caller.
func TestSignaturePolicies_NamesTheTenant(t *testing.T) {
	svc := setupDeriveService(t)
	referencePolicyScopes(t, svc, "acme")["tenant"]("ECDSA-SHA384")
	_, own, err := svc.SignaturePolicies(context.Background(), "acme")
	require.NoError(t, err)
	require.NotNil(t, own)
	assert.Equal(t, []cryptoagility.Name{"ECDSA-SHA384"}, own.Uses[0].Allowed)
	_, other, err := svc.SignaturePolicies(context.Background(), "globex")
	require.NoError(t, err)
	assert.Nil(t, other)
}
