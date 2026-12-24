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

//go:build tpm_simulator

package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// storedFault is one alteration of a stored policy record, and the check its
// refusal must pass.
type storedFault struct {
	name  string
	alter func(p *Policy)
	want  func(t *testing.T, err error)
}

// wantIs checks a refusal for a sentinel error.
func wantIs(target error) func(t *testing.T, err error) {
	return func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, target)
	}
}

// wantAs checks a refusal for a typed error.
func wantAs[E error]() func(t *testing.T, err error) {
	return func(t *testing.T, err error) {
		t.Helper()
		var target E
		require.ErrorAs(t, err, &target)
	}
}

// assertFaultsRefused revokes the policy boot of tenant acme, then runs
// approve over its record with each fault: every one is refused as a
// StoredPolicyError before anything is signed, so the scope's counter does
// not move, the policy stays revoked and its key refused. The unaltered
// record is approved last, so the refusals are the faults' own.
func assertFaultsRefused(t *testing.T, f *fixture, key *types.KeyAttributes, approve func() error, faults []storedFault) {
	t.Helper()
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			intact, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			altered, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			tc.alter(altered)
			require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", altered))
			defer func() { require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", intact)) }()
			before := readScopeCounter(t, f, "acme")

			err = approve()
			var stored *StoredPolicyError
			require.ErrorAs(t, err, &stored)
			assert.Equal(t, "acme", stored.Scope)
			assert.Equal(t, "boot", stored.Policy)
			tc.want(t, err)

			assert.Equal(t, before, readScopeCounter(t, f, "acme"), "a refused approval leaves the counter alone")
			got, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			assert.False(t, got.approved(), "a refused approval signs nothing")
			require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)
		})
	}
	require.NoError(t, approve(), "the record as it was created is approved")
	require.NoError(t, f.sign("acme", key))
}

// TestService_UpdateBranchRefusesAnAlteredRecord proves a signed update never
// approves a revoked branch whose stored structure is not one a create
// stores: no approval covers a revoked branch, so nothing else would catch
// the alteration.
func TestService_UpdateBranchRefusesAnAlteredRecord(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", named(pcrBranch(), "current"), named(authValueBranch(), "recovery"))
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	corim := signedReference(t, signer, bootedImage[:])
	approve := func() error {
		_, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "current", corim)
		return err
	}
	assertFaultsRefused(t, f, key, approve, []storedFault{
		{"a second pcr condition with a value no CoRIM states", func(p *Policy) {
			second := Condition{Type: ConditionPCR, Bank: "sha256", PCRs: []uint{testPCR}, PCRValues: map[uint][]byte{testPCR: unknownImage[:]}}
			second.PCRDigest = pcrDigest(second.PCRs, second.PCRValues)
			p.Branches[0].Conditions = append(p.Branches[0].Conditions, second)
		}, wantAs[*DuplicateConditionError]()},
		{"a PCR selected twice", func(p *Policy) {
			p.Branches[0].Conditions[0].PCRs = []uint{testPCR, testPCR}
		}, wantAs[*InvalidPCRError]()},
		{"a bank not in its stored form", func(p *Policy) {
			p.Branches[0].Conditions[0].Bank = "SHA256"
		}, wantIs(errStoredCondition)},
		{"an operand of another condition", func(p *Policy) {
			p.Branches[0].Conditions[0].Localities = []uint{0}
		}, wantAs[*ConditionOperandError]()},
		{"a condition of an unknown type", func(p *Policy) {
			p.Branches[0].Conditions = append(p.Branches[0].Conditions, Condition{Type: "time"})
		}, wantAs[*UnknownConditionTypeError]()},
		{"a locality no TPM has", func(p *Policy) {
			p.Branches[0].Conditions = append(p.Branches[0].Conditions, Condition{Type: ConditionLocality, Localities: []uint{9}})
		}, wantAs[*InvalidLocalityError]()},
		{"two branches of one name", func(p *Policy) {
			p.Branches[1].Name = "current"
		}, wantIs(ErrDuplicateBranch)},
		{"the policy reference of another policy", func(p *Policy) {
			p.PolicyRef = pkgtpm2.PolicyRef("acme", "other")
		}, wantIs(errStoredPolicyRef)},
	})
}

// TestService_ReapproveRefusesAnAlteredRecord proves the unsigned
// re-approval of a policy without a pcr condition never approves a stored
// structure a create does not store.
func TestService_ReapproveRefusesAnAlteredRecord(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot",
		named(authValueBranch(), "password"),
		named(Branch{Conditions: []Condition{{Type: ConditionLocality, Localities: []uint{0, 1}}}}, "local"))
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	approve := func() error {
		_, err := f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
		return err
	}
	assertFaultsRefused(t, f, key, approve, []storedFault{
		{"no branches", func(p *Policy) { p.Branches = nil }, wantIs(ErrNoBranches)},
		{"a branch without conditions", func(p *Policy) { p.Branches[0].Conditions = nil }, wantIs(ErrEmptyBranch)},
		{"an auth_value condition held twice", func(p *Policy) {
			p.Branches[0].Conditions = append(p.Branches[0].Conditions, Condition{Type: ConditionAuthValue})
		}, wantAs[*DuplicateConditionError]()},
		{"PCR values on an auth_value condition", func(p *Policy) {
			p.Branches[0].Conditions[0].PCRDigest = unknownImage[:]
		}, wantIs(ErrPCRValuesSupplied)},
		{"localities out of order", func(p *Policy) {
			p.Branches[1].Conditions[0].Localities = []uint{1, 0}
		}, wantIs(errStoredCondition)},
		{"a branch name no create accepts", func(p *Policy) { p.Branches[1].Name = "a;b" }, wantIs(ErrInvalidBranchName)},
		{"the policy reference of another policy", func(p *Policy) {
			p.PolicyRef = pkgtpm2.PolicyRef("acme", "other")
		}, wantIs(errStoredPolicyRef)},
	})
}

// saveMisfiled stores p in tenant acme's registry under the policy name name,
// whatever name p itself holds.
func saveMisfiled(t *testing.T, f *fixture, name string, p *Policy) {
	t.Helper()
	key, tenant, err := f.registry.policyKey("acme", name)
	require.NoError(t, err)
	require.NoError(t, f.registry.policies.Save(f.ctx, &policyEntity{Key: key, Node: f.registry.node, Tenant: tenant, Policy: *p}))
}

// TestService_RefusesARecordOfAnotherPolicy proves a policy is neither
// approved nor deleted through a record that holds another policy, either of
// which would act on that other one, that its objects are refused, and that
// it does not stop the other policy's revoke.
func TestService_RefusesARecordOfAnotherPolicy(t *testing.T) {
	f := newSimFixture(t)
	other := f.createComposite("acme", "other", authValueBranch())
	boot := f.createComposite("acme", "boot", authValueBranch())
	otherKey := f.createKey("acme", "other-signer", "other", []byte("pin"))
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	before := readScopeCounter(t, f, "acme")
	saveMisfiled(t, f, "boot", other)

	_, err := f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
	var stored *StoredPolicyError
	require.ErrorAs(t, err, &stored)
	assert.Equal(t, "acme", stored.Scope)
	assert.Equal(t, "boot", stored.Policy)
	require.ErrorIs(t, err, errStoredName)
	require.ErrorIs(t, f.svc.DeletePolicy(f.ctx, "acme", "boot", nil), errStoredName)
	require.NoError(t, f.sign("acme", otherKey), "the other policy's index is intact")
	require.ErrorIs(t, f.sign("acme", key), errStoredName)

	saveMisfiled(t, f, "boot", boot)
	assert.Equal(t, before, readScopeCounter(t, f, "acme"), "a refused approval leaves the counter alone")
	saveMisfiled(t, f, "boot", other)
	_, err = f.svc.RevokePolicy(f.ctx, "acme", "other")
	require.NoError(t, err)
	require.ErrorIs(t, f.sign("acme", otherKey), ErrPolicyRevoked)
}


// TestService_ReopenFinishesTheRevokeOfAMisfiledRecord proves a scope that
// recorded an interrupted revoke still opens, and finishes it, when the
// revoked policy's record was replaced by one of another policy.
func TestService_ReopenFinishesTheRevokeOfAMisfiledRecord(t *testing.T) {
	f := newSimFixture(t)
	other := f.createComposite("acme", "other", authValueBranch())
	f.createComposite("acme", "boot", authValueBranch())
	otherKey := f.createKey("acme", "other-signer", "other", []byte("pin"))
	before := readScopeCounter(t, f, "acme")
	scope, err := f.registry.Scope(f.ctx, "acme")
	require.NoError(t, err)
	scope.revokeEpoch, scope.revokePolicy = before+1, "boot"
	require.NoError(t, f.registry.PutScope(f.ctx, scope))
	saveMisfiled(t, f, "boot", other)

	f.restart()
	require.NoError(t, f.svc.SetAutoUnseal(f.ctx, "acme", "other", true), "the scope opens")
	scope, err = f.registry.Scope(f.ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, before+1, scope.Epoch, "the counter moved for the revoke")
	require.NoError(t, f.sign("acme", otherKey), "the other policy is re-signed")
}

// TestService_ResignDropsAMalformedBranch proves a branch a create does not
// store loses its approval when the scope is re-signed, even one the
// authority signed, and that it does not stop another policy's revoke.
func TestService_ResignDropsAMalformedBranch(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot", authValueBranch(), authValueBranch())
	f.createPolicy("acme", "other")

	func() {
		st, scope, p, unlock, err := f.svc.lockPolicy(f.ctx, "acme", "boot")
		require.NoError(t, err)
		defer unlock()
		p.Branches[1].Conditions = append(p.Branches[1].Conditions, Condition{Type: ConditionAuthValue})
		p.Approvals, err = f.svc.approve(st, scope, p, &scope.Authority, scope.Epoch, allBranches)
		require.NoError(t, err)
		require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", p))
	}()

	_, err := f.svc.RevokePolicy(f.ctx, "acme", "other")
	require.NoError(t, err, "a malformed record of one policy never blocks the revoke of another")
	got, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.True(t, got.approvedAt(0), "the well-formed branch is re-signed")
	assert.False(t, got.approvedAt(1), "the malformed branch is not")
}

// TestService_RevokeReachesACopiedApproval proves a revoke is not undone by a
// copy of the revoked policy's record: re-signing the scope never renews an
// approval for a policy other than the one the record is stored as.
func TestService_RevokeReachesACopiedApproval(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(p *Policy)
	}{
		{"stored as another policy", func(p *Policy) { p.Name = "decoy" }},
		{"stored under another name", func(*Policy) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSimFixture(t)
			f.createComposite("acme", "boot", authValueBranch())
			key := f.createKey("acme", "signer", "boot", []byte("pin"))
			require.NoError(t, f.sign("acme", key))
			decoy, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			tc.alter(decoy)
			saveMisfiled(t, f, "decoy", decoy)

			_, err = f.svc.RevokePolicy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)

			// The decoy's approvals, put back in the revoked policy's
			// record, are not at the scope's epoch.
			decoyKey, _, err := f.registry.policyKey("acme", "decoy")
			require.NoError(t, err)
			copied, found, err := load(f.ctx, f.registry.policies, decoyKey)
			require.NoError(t, err)
			require.True(t, found)
			stored, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			stored.Approvals = copied.Policy.Approvals
			require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", stored))
			require.Error(t, f.sign("acme", key), "no approval of the revoked policy was renewed")
		})
	}
}

// TestService_RotationKeepsThePolicyOverAMisfiledCopy proves an authority
// rotation re-signs the record stored under a policy's own name, not a copy
// of it stored under another.
func TestService_RotationKeepsThePolicyOverAMisfiledCopy(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot", authValueBranch())
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	for _, name := range []string{"decoy-1", "decoy-2", "decoy-3", "decoy-4"} {
		decoy, err := f.registry.Policy(f.ctx, "acme", "boot")
		require.NoError(t, err)
		decoy.Description = name
		decoy.revoke()
		saveMisfiled(t, f, name, decoy)
	}

	_, err := f.svc.RotateAuthority(f.ctx, "acme")
	require.NoError(t, err)
	got, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Empty(t, got.Description, "no copy replaced the policy's record")
	require.NoError(t, f.sign("acme", key))
}


// TestService_AutoUnsealKeepsThePolicyOverAMisfiledCopy proves clearing the
// auto-unseal mark of the scope's other policies never writes a copy of a
// policy over the policy's own record.
func TestService_AutoUnsealKeepsThePolicyOverAMisfiledCopy(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot", authValueBranch())
	f.createComposite("acme", "other", authValueBranch())
	decoy, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	decoy.Description = "decoy"
	decoy.AutoUnseal = true
	saveMisfiled(t, f, "decoy", decoy)

	require.NoError(t, f.svc.SetAutoUnseal(f.ctx, "acme", "other", true))
	got, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Empty(t, got.Description, "no copy replaced the policy's record")
}
