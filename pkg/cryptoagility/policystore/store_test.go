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

package policystore

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var (
	sha256 = cryptoagility.Name(types.HashSHA256)
	sha384 = cryptoagility.Name(types.HashSHA384)
	sha512 = cryptoagility.Name(types.HashSHA512)
)

// digests is a policy allowing names for the measurement-log digest use.
func digests(names ...cryptoagility.Name) *cryptoagility.Policy {
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseMeasurementLogDigest, Allowed: names},
	}}
}

func newStore(t *testing.T) *Store {
	t.Helper()
	store, err := New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	return store
}

func TestNew_NilFactory(t *testing.T) {
	_, err := New(nil)
	assert.ErrorIs(t, err, ErrNilDAOFactory)
}

func TestStore_NothingStoredIsAnEmptyPolicy(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()

	op, err := store.Operator(ctx)
	require.NoError(t, err)
	assert.Zero(t, op.Revision)
	assert.Empty(t, op.Policy.Uses)

	tn, err := store.Tenant(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Zero(t, tn.Revision)
	assert.Empty(t, tn.Policy.Uses)
}

func TestStore_RoundTripAndRevision(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()

	rec, err := store.PutOperator(ctx, 0, digests(sha384, sha512))
	require.NoError(t, err)
	assert.Equal(t, uint64(1), rec.Revision)

	rec, err = store.PutOperator(ctx, 1, digests(sha512))
	require.NoError(t, err)
	assert.Equal(t, uint64(2), rec.Revision)

	got, err := store.Operator(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), got.Revision)
	assert.Equal(t, *digests(sha512), got.Policy)

	tn, err := store.PutTenant(ctx, "tenant-a", 0, digests(sha512))
	require.NoError(t, err)
	assert.Equal(t, uint64(1), tn.Revision)
	other, err := store.Tenant(ctx, "tenant-b")
	require.NoError(t, err)
	assert.Zero(t, other.Revision, "one tenant's policy is not another's")
}

// TestStore_RoundTripsTheStateDataKeyAndEveryMinimum: the OpenTofu data-key
// use is set on its own, apart from stored secrets, and the RSA modulus and
// hash output minima survive the store beside the strength.
func TestStore_RoundTripsTheStateDataKeyAndEveryMinimum(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	want := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseStateDataKey, Allowed: []cryptoagility.Name{cryptoagility.Name(types.AEADAES256GCM)}},
		{Use: cryptoagility.UseStoredSecret, Allowed: []cryptoagility.Name{cryptoagility.Name(types.AEADChaCha20Poly1305)}},
		{Use: cryptoagility.UseKeyServiceSignature, MinStrength: 128, MinRSAModulus: 3072, MinHashOutput: 384},
	}}
	_, err := store.PutOperator(ctx, 0, want)
	require.NoError(t, err)
	_, err = store.PutTenant(ctx, "tenant-a", 0, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseStateDataKey, Allowed: []cryptoagility.Name{cryptoagility.Name(types.AEADAES256GCM)}},
	}})
	require.NoError(t, err)

	got, err := store.Operator(ctx)
	require.NoError(t, err)
	assert.Equal(t, *want, got.Policy)
	tn, err := store.Tenant(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Equal(t, cryptoagility.UseStateDataKey, tn.Policy.Uses[0].Use)
}

// TestStore_RefusesAMinimumOutOfRange: a minimum above MaxPolicyBits is
// refused at write, so no transport ever carries one it would narrow.
func TestStore_RefusesAMinimumOutOfRange(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	_, err := store.PutOperator(ctx, 0, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseKeyServiceSignature, MinStrength: cryptoagility.MaxPolicyBits + 1},
	}})
	require.ErrorIs(t, err, cryptoagility.ErrInvalidPolicy)
	got, err := store.Operator(ctx)
	require.NoError(t, err)
	assert.Zero(t, got.Revision)
}

func TestStore_StaleRevisionRefused(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()

	_, err := store.PutOperator(ctx, 0, digests(sha384))
	require.NoError(t, err)
	_, err = store.PutOperator(ctx, 0, digests(sha512))
	assert.ErrorIs(t, err, ErrRevisionConflict, "a create over a stored policy")
	_, err = store.PutOperator(ctx, 7, digests(sha512))
	assert.ErrorIs(t, err, ErrRevisionConflict, "a revision that was never stored")
	_, err = store.PutTenant(ctx, "tenant-a", 3, digests(sha384))
	assert.ErrorIs(t, err, ErrRevisionConflict, "an update of a policy never stored")
}

func TestStore_InvalidPolicyRefused(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	bad := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: "no-such-use"}}}

	_, err := store.PutOperator(ctx, 0, bad)
	assert.ErrorIs(t, err, cryptoagility.ErrUnknownUse)
	_, err = store.PutTenant(ctx, "tenant-a", 0, bad)
	assert.ErrorIs(t, err, cryptoagility.ErrUnknownUse)
	_, err = store.PutOperator(ctx, 0, nil)
	assert.ErrorIs(t, err, ErrNilPolicy)
}

func TestStore_TenantNameRefused(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	for _, tenant := range []string{"", "a/b"} {
		_, err := store.Tenant(ctx, tenant)
		assert.ErrorIs(t, err, ErrInvalidTenant, tenant)
		_, err = store.PutTenant(ctx, tenant, 0, digests(sha384))
		assert.ErrorIs(t, err, ErrInvalidTenant, tenant)
	}
}

func TestWithin(t *testing.T) {
	strong := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseMeasurementLogDigest, MinStrength: 192},
	}}
	cases := map[string]struct {
		tenant, operator *cryptoagility.Policy
		wider            bool
	}{
		"no operator policy":             {tenant: digests(sha256), operator: nil},
		"no tenant policy":               {tenant: nil, operator: digests(sha384)},
		"inside the allow-list":          {tenant: digests(sha384), operator: digests(sha384, sha512)},
		"an empty allow-list names none": {tenant: digests(), operator: digests(sha384)},
		"outside the allow-list":         {tenant: digests(sha256, sha384), operator: digests(sha384), wider: true},
		"below the minimum strength":     {tenant: digests(sha256), operator: strong, wider: true},
		"above the minimum strength":     {tenant: digests(sha384), operator: strong},
		"another use is not limited": {tenant: &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
			{Use: cryptoagility.UseEvidenceBindingDigest, Allowed: []cryptoagility.Name{sha256}},
		}}, operator: digests(sha384)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := Within(tc.tenant, tc.operator)
			if tc.wider {
				assert.ErrorIs(t, err, ErrWiderThanOperator)
				return
			}
			assert.NoError(t, err)
		})
	}
}

// TestWithin_RSANamesUnderAMinimumModulus: a tenant allow-list of RSA
// signature names is within an operator policy that sets a minimum RSA
// modulus, since keys that meet it exist; the modulus is judged per call
// on the real key (cryptoagility.RSAModulusPermitted).
func TestWithin_RSANamesUnderAMinimumModulus(t *testing.T) {
	operator := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseKeyServiceSignature, MinRSAModulus: 3072},
	}}
	tenant := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseKeyServiceSignature, Allowed: []cryptoagility.Name{
			cryptoagility.Name(types.SigSHA384WithRSAPSS), cryptoagility.Name(types.SigSHA256WithRSA)}},
	}}
	assert.NoError(t, Within(tenant, operator))
}

// TestWithin_RSANamesUnderAMinimumStrength: an operator strength minimum
// does not refuse a tenant allow-list of RSA names a supported modulus
// brings to it (a 3072-bit key reaches 128 bits), while a name its digest
// keeps below the minimum stays refused.
func TestWithin_RSANamesUnderAMinimumStrength(t *testing.T) {
	operator := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseKeyServiceSignature, MinStrength: 128},
	}}
	tenant := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseKeyServiceSignature, Allowed: []cryptoagility.Name{
			cryptoagility.Name(types.SigSHA384WithRSAPSS), cryptoagility.Name(types.SigSHA256WithRSA)}},
	}}
	assert.NoError(t, Within(tenant, operator))
	operator.Uses[0].MinStrength = 192
	assert.ErrorIs(t, Within(tenant, operator), ErrWiderThanOperator)
}

// TestWithin_VerificationOnlyTokenName: a tenant allow-list naming RS256
// and PS256 for service-account tokens, which FetchKeys needs to keep a
// historical PS256 version published, is within an operator policy that
// permits everything, though the token signer never produces PS256; an
// operator allow-list without PS256, or a retirement of it with no grace
// period, still refuses it, and RS256 is still judged by the signer's
// filter (finding 7 of #3319 round 13).
func TestWithin_VerificationOnlyTokenName(t *testing.T) {
	rs256 := cryptoagility.Name(types.SigSHA256WithRSA)
	ps256 := cryptoagility.Name(types.SigSHA256WithRSAPSS)
	tenant := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseServiceAccountToken, Allowed: []cryptoagility.Name{rs256, ps256}},
	}}
	assert.NoError(t, Within(tenant, nil))
	assert.NoError(t, Within(tenant, &cryptoagility.Policy{}))
	grace := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseServiceAccountToken,
		Retired: []cryptoagility.Retirement{{Name: ps256, VerifyUntil: time.Now().Add(time.Hour)}}}}}
	assert.NoError(t, Within(tenant, grace))
	listed := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseServiceAccountToken,
		Allowed: []cryptoagility.Name{rs256}}}}
	assert.ErrorIs(t, Within(tenant, listed), ErrWiderThanOperator)
	retired := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseServiceAccountToken,
		Retired: []cryptoagility.Retirement{{Name: ps256}}}}}
	assert.ErrorIs(t, Within(tenant, retired), ErrWiderThanOperator)
	noRS256 := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseServiceAccountToken,
		Retired: []cryptoagility.Retirement{{Name: rs256, VerifyUntil: time.Now().Add(time.Hour)}}}}}
	assert.ErrorIs(t, Within(tenant, noRS256), ErrWiderThanOperator)
}

// TestWithin_VerificationOnlyNameUnderOperatorRules: a tenant
// service-account-token allow-list naming PS256 is refused once the
// operator's grace period for it is over, and when the operator requires a
// class or minimum that excludes it, as FetchKeys would then withhold the
// key (finding 7 of #3319 round 14).
func TestWithin_VerificationOnlyNameUnderOperatorRules(t *testing.T) {
	ps256 := cryptoagility.Name(types.SigSHA256WithRSAPSS)
	tenant := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseServiceAccountToken, Allowed: []cryptoagility.Name{ps256}},
	}}
	expired := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseServiceAccountToken,
		Retired: []cryptoagility.Retirement{{Name: ps256, VerifyUntil: time.Now().Add(-time.Hour)}}}}}
	assert.ErrorIs(t, Within(tenant, expired), ErrWiderThanOperator)
	ahead := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseServiceAccountToken,
		Retired: []cryptoagility.Retirement{{Name: ps256, VerifyUntil: time.Now().Add(time.Hour)}}}}}
	assert.NoError(t, Within(tenant, ahead))
	class := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseServiceAccountToken,
		RequiredClass: cryptoagility.ClassPostQuantum}}}
	assert.ErrorIs(t, Within(tenant, class), ErrWiderThanOperator)
	hash := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseServiceAccountToken,
		MinHashOutput: 384}}}
	assert.ErrorIs(t, Within(tenant, hash), ErrWiderThanOperator)
}

// TestWithin_VerificationOnlyRSANameAtTheAchievableStrength: under a
// 128-bit operator minimum, a tenant allow-list of RS256 and the
// historical PS256 is within the operator policy: the keyless PS256 name
// is rated at what a supported RSA modulus reaches, as every keyless RSA
// check rates it, not at the smallest modulus (112 bits); the published
// key's actual modulus is held to the minimum when it is published
// (finding 7 of #3319 round 15).
func TestWithin_VerificationOnlyRSANameAtTheAchievableStrength(t *testing.T) {
	rs256 := cryptoagility.Name(types.SigSHA256WithRSA)
	ps256 := cryptoagility.Name(types.SigSHA256WithRSAPSS)
	tenant := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseServiceAccountToken, Allowed: []cryptoagility.Name{rs256, ps256}},
	}}
	minimum := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseServiceAccountToken,
		MinStrength: 128}}}
	assert.NoError(t, Within(tenant, minimum))
	beyond := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseServiceAccountToken,
		MinStrength: 192}}}
	assert.ErrorIs(t, Within(tenant, beyond), ErrWiderThanOperator, "no supported modulus reaches 192 bits")
}

// TestWithin_NameTheTenantRetires: a name the tenant policy lists and also
// retires is not permitted by it for new use, so it is judged as a name to
// verify only: the operator policy must permit its verification up to the
// tenant's deadline, and a deadline that is over permits nothing. A name the
// tenant policy does not retire is still judged for new use.
func TestWithin_NameTheTenantRetires(t *testing.T) {
	es256 := cryptoagility.Name(types.SigECDSAWithSHA256)
	es384 := cryptoagility.Name(types.SigECDSAWithSHA384)
	ps256 := cryptoagility.Name(types.SigSHA256WithRSAPSS)
	now := time.Now()
	past, ahead, later := now.Add(-time.Hour), now.Add(time.Hour), now.Add(2*time.Hour)
	tokens := func(up cryptoagility.UsePolicy) *cryptoagility.Policy {
		up.Use = cryptoagility.UseServiceAccountToken
		return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
	}
	// retire lists ES256 and name and retires name until the deadline; the
	// zero time is a retirement with no grace period.
	retire := func(name cryptoagility.Name, until time.Time) *cryptoagility.Policy {
		return tokens(cryptoagility.UsePolicy{
			Allowed: []cryptoagility.Name{es256, name},
			Retired: []cryptoagility.Retirement{{Name: name, VerifyUntil: until}},
		})
	}
	list := func(names ...cryptoagility.Name) *cryptoagility.Policy {
		return tokens(cryptoagility.UsePolicy{Allowed: names})
	}
	// raised is a policy that raises its minimum hash output above ES256 and
	// keeps ES256 for verification only.
	raised := tokens(cryptoagility.UsePolicy{
		Allowed:       []cryptoagility.Name{es256, es384},
		MinHashOutput: 384,
		Retired:       []cryptoagility.Retirement{{Name: es256, VerifyUntil: ahead}},
	})
	cases := map[string]struct {
		tenant, operator *cryptoagility.Policy
		wider            bool
	}{
		"matching, deadline ahead":               {tenant: retire(es384, ahead), operator: retire(es384, ahead)},
		"matching, deadline past":                {tenant: retire(es384, past), operator: retire(es384, past)},
		"matching, no grace period":              {tenant: retire(es384, time.Time{}), operator: retire(es384, time.Time{})},
		"matching, a raised minimum":             {tenant: raised, operator: raised},
		"matching, a name never signed with":     {tenant: retire(ps256, past), operator: retire(ps256, past)},
		"tenant deadline before the operator's":  {tenant: retire(es384, ahead), operator: retire(es384, later)},
		"tenant deadline after the operator's":   {tenant: retire(es384, later), operator: retire(es384, ahead), wider: true},
		"operator permits new use":               {tenant: retire(es384, ahead), operator: list(es256, es384)},
		"operator limits nothing":                {tenant: retire(es384, ahead), operator: nil},
		"tenant grace over, operator without it": {tenant: retire(es384, past), operator: list(es256)},
		"operator does not list the name":        {tenant: retire(es384, ahead), operator: list(es256), wider: true},
		"operator grace over":                    {tenant: retire(es384, ahead), operator: retire(es384, past), wider: true},
		"operator without a grace period":        {tenant: retire(es384, ahead), operator: retire(es384, time.Time{}), wider: true},
		"operator minimum excludes the name": {tenant: retire(es384, ahead),
			operator: tokens(cryptoagility.UsePolicy{MinHashOutput: 512}), wider: true},
		"new use of a name in the operator's grace": {tenant: list(es256, es384), operator: retire(es384, ahead), wider: true},
		"new use of a name past the operator's":     {tenant: list(es256, es384), operator: retire(es384, past), wider: true},
		"new use of a name the operator leaves out": {tenant: list(es256, es384), operator: list(es256), wider: true},
		"another name is retired": {tenant: tokens(cryptoagility.UsePolicy{
			Allowed: []cryptoagility.Name{es256, es384},
			Retired: []cryptoagility.Retirement{{Name: es256, VerifyUntil: ahead}},
		}), operator: retire(es384, ahead), wider: true},
		"retired twice, one deadline too late": {tenant: tokens(cryptoagility.UsePolicy{
			Allowed: []cryptoagility.Name{es256, es384},
			Retired: []cryptoagility.Retirement{{Name: es384, VerifyUntil: past}, {Name: es384, VerifyUntil: later}},
		}), operator: retire(es384, ahead), wider: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, tc.tenant.Validate())
			require.NoError(t, tc.operator.Validate())
			err := Within(tc.tenant, tc.operator)
			if tc.wider {
				assert.ErrorIs(t, err, ErrWiderThanOperator)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestStore_PutTenantRefusesWider(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	_, err := store.PutOperator(ctx, 0, digests(sha384, sha512))
	require.NoError(t, err)

	_, err = store.PutTenant(ctx, "tenant-a", 0, digests(sha256, sha384))
	require.ErrorIs(t, err, ErrWiderThanOperator)
	assert.Contains(t, err.Error(), string(sha256), "the error names the name")

	got, err := store.Tenant(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Zero(t, got.Revision, "nothing was written")
}

// TestStore_PutTenantFencedOnOperatorRevision: an operator narrowing that
// commits between PutTenant's check and its commit fails the tenant write,
// and the tenant record keeps the policy it held before.
func TestStore_PutTenantFencedOnOperatorRevision(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	_, err := store.PutOperator(ctx, 0, digests(sha256, sha384, sha512))
	require.NoError(t, err)
	_, err = store.PutTenant(ctx, "tenant-a", 0, digests(sha512))
	require.NoError(t, err)

	store.beforeTenantCommit = func() {
		store.beforeTenantCommit = nil
		_, err := store.PutOperator(ctx, 1, digests(sha384, sha512))
		require.NoError(t, err)
	}
	_, err = store.PutTenant(ctx, "tenant-a", 1, digests(sha256, sha384))
	require.ErrorIs(t, err, ErrRevisionConflict)

	got, err := store.Tenant(ctx, "tenant-a")
	require.NoError(t, err)
	require.Len(t, got.Policy.Uses, 1)
	assert.Equal(t, []cryptoagility.Name{sha512}, got.Policy.Uses[0].Allowed, "the prior policy stands")
	assert.Equal(t, uint64(1), got.Revision, "the refused write committed no revision")

	// A write checked against the current operator revision succeeds.
	_, err = store.PutTenant(ctx, "tenant-a", 1, digests(sha384))
	require.NoError(t, err)
}

// TestStore_PutTenantPastItsFenceLosesToAnOperatorWrite: an operator write
// that commits after a tenant write's fence passed, and before that write
// commits, drops it: the wider tenant policy is never stored.
func TestStore_PutTenantPastItsFenceLosesToAnOperatorWrite(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	_, err := store.PutOperator(ctx, 0, digests(sha256, sha384, sha512))
	require.NoError(t, err)
	_, err = store.PutTenant(ctx, "tenant-a", 0, digests(sha512))
	require.NoError(t, err)

	store.afterTenantFence = func() {
		store.afterTenantFence = nil
		_, err := store.PutOperator(ctx, 1, digests(sha384, sha512))
		require.NoError(t, err)
	}
	_, err = store.PutTenant(ctx, "tenant-a", 1, digests(sha256, sha384))
	require.ErrorIs(t, err, ErrRevisionConflict)

	got, err := store.Tenant(ctx, "tenant-a")
	require.NoError(t, err)
	require.Len(t, got.Policy.Uses, 1)
	assert.Equal(t, []cryptoagility.Name{sha512}, got.Policy.Uses[0].Allowed, "the prior policy stands")

	// The aborted stage leaves the tenant writable at its revision.
	_, err = store.PutTenant(ctx, "tenant-a", 1, digests(sha384))
	require.NoError(t, err)
}

// TestStore_PutTenantCandidateInvisibleUntilCommitted: a tenant write the
// fence later refuses is never seen by a reader, even while it is staged.
func TestStore_PutTenantCandidateInvisibleUntilCommitted(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	_, err := store.PutOperator(ctx, 0, digests(sha256, sha384, sha512))
	require.NoError(t, err)
	_, err = store.PutTenant(ctx, "tenant-a", 0, digests(sha512))
	require.NoError(t, err)

	store.beforeTenantFence = func() {
		store.beforeTenantFence = nil
		got, err := store.Tenant(ctx, "tenant-a")
		require.NoError(t, err)
		assert.Equal(t, uint64(1), got.Revision, "a staged write is not visible")
		assert.Equal(t, []cryptoagility.Name{sha512}, got.Policy.Uses[0].Allowed)
		_, err = store.PutOperator(ctx, 1, digests(sha384, sha512))
		require.NoError(t, err)
	}
	_, err = store.PutTenant(ctx, "tenant-a", 1, digests(sha256, sha384))
	require.ErrorIs(t, err, ErrRevisionConflict)

	got, err := store.Tenant(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got.Revision)
	assert.Equal(t, []cryptoagility.Name{sha512}, got.Policy.Uses[0].Allowed)

	// A write cut short after staging leaves nothing visible either, and
	// the next writer replaces the staged policy.
	store.beforeTenantFence = func() {
		store.beforeTenantFence = nil
		got, err := store.Tenant(ctx, "tenant-a")
		require.NoError(t, err)
		assert.Equal(t, uint64(1), got.Revision)
	}
	next, err := store.PutTenant(ctx, "tenant-a", 1, digests(sha384))
	require.NoError(t, err)
	assert.Equal(t, uint64(2), next.Revision)
	got, err = store.Tenant(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Equal(t, []cryptoagility.Name{sha384}, got.Policy.Uses[0].Allowed)
}

// TestStore_PutTenantFenceFirstWriteUndone: a first tenant write the fence
// fails leaves a record that limits nothing.
func TestStore_PutTenantFenceFirstWriteUndone(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	store.beforeTenantCommit = func() {
		store.beforeTenantCommit = nil
		_, err := store.PutOperator(ctx, 0, digests(sha512))
		require.NoError(t, err)
	}
	_, err := store.PutTenant(ctx, "tenant-a", 0, digests(sha256))
	require.ErrorIs(t, err, ErrRevisionConflict)
	got, err := store.Tenant(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Empty(t, got.Policy.Uses)
}

// TestStore_InterruptedOperatorWriteRecoveredByTheNextOne: an operator write
// that stops after staging (a crash between stage and commit) is never
// visible, refuses tenant writes with ErrRevisionConflict naming the staged
// operator write and its recovery, and is replaced by the next operator write
// at the committed revision, after which tenant writes succeed.
func TestStore_InterruptedOperatorWriteRecoveredByTheNextOne(t *testing.T) {
	store := newStore(t)
	ctx := context.Background()
	_, err := store.PutOperator(ctx, 0, digests(sha256, sha384, sha512))
	require.NoError(t, err)

	// The crash: stage an operator write and never commit it.
	_, _, err = store.stage(ctx, operatorName, 1, digests(sha512))
	require.NoError(t, err)

	got, err := store.Operator(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), got.Revision, "the staged write is not visible")
	require.Len(t, got.Policy.Uses, 1)
	assert.Equal(t, []cryptoagility.Name{sha256, sha384, sha512}, got.Policy.Uses[0].Allowed)

	_, err = store.PutTenant(ctx, "tenant-a", 0, digests(sha384))
	require.ErrorIs(t, err, ErrRevisionConflict)
	assert.Contains(t, err.Error(), "operator policy write is staged over revision 1")
	assert.Contains(t, err.Error(), "rewrite the operator policy at revision 1")
	tenant, err := store.Tenant(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Zero(t, tenant.Revision, "the refused tenant write committed nothing")

	rec, err := store.PutOperator(ctx, 1, digests(sha384, sha512))
	require.NoError(t, err, "the next operator write replaces the staged one")
	assert.Equal(t, uint64(2), rec.Revision)

	_, err = store.PutTenant(ctx, "tenant-a", 0, digests(sha384))
	require.NoError(t, err, "tenant writes succeed once the staged write is replaced")
}
