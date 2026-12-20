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
		{Use: cryptoagility.UseSignedDocument, MinStrength: 128, MinRSAModulus: 3072, MinHashOutput: 384},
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
		{Use: cryptoagility.UseSignedDocument, MinStrength: cryptoagility.MaxPolicyBits + 1},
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
