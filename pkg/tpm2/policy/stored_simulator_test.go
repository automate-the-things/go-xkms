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
	"fmt"
	"slices"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// storedForm is one stored form a create does not make, and the check its
// refusal must pass.
type storedForm struct {
	name   string
	change func(p *Policy)
	want   func(t *testing.T, err error)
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

// assertFormsRefused revokes the policy boot of tenant acme, then runs
// approve over its record in each form: every one is refused as a
// StoredPolicyError before anything is signed, so the scope's counter does
// not move, the policy stays revoked and its key refused. The record as it
// was created is approved last, so the refusals are the forms' own.
func assertFormsRefused(t *testing.T, f *fixture, key *types.KeyAttributes, approve func() error, forms []storedForm) {
	t.Helper()
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	for _, tc := range forms {
		t.Run(tc.name, func(t *testing.T) {
			intact, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			changed, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			tc.change(changed)
			require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", changed))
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

// TestService_UpdateBranchRequiresTheCreatedForm proves a signed update never
// approves a revoked branch whose stored structure is not one a create
// stores.
func TestService_UpdateBranchRequiresTheCreatedForm(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", named(pcrBranch(), "current"), named(authValueBranch(), "recovery"))
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	corim := signedReference(t, signer, bootedImage[:])
	approve := func() error {
		_, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "current", corim)
		return err
	}
	assertFormsRefused(t, f, key, approve, []storedForm{
		{"two pcr conditions", func(p *Policy) {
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
		{"another PCR than the created one", func(p *Policy) {
			p.Branches[0].Conditions[0].PCRs = []uint{driftPCR}
		}, wantIs(errStoredDefinition)},
		{"a condition the create did not have", func(p *Policy) {
			p.Branches[0].Conditions = append(p.Branches[0].Conditions, Condition{Type: ConditionAuthValue})
		}, wantIs(errStoredDefinition)},
		{"a branch the create had removed", func(p *Policy) {
			p.Branches = p.Branches[:1]
		}, wantIs(errStoredDefinition)},
		{"no signed definition", func(p *Policy) { p.definition = nil }, wantIs(errStoredDefinition)},
		{"a definition no authority signed", func(p *Policy) {
			signature := slices.Clone(p.definition.Signature)
			signature[len(signature)-1] ^= 1
			p.definition = &definitionSignature{AuthorityGeneration: p.definition.AuthorityGeneration, Signature: signature}
		}, wantIs(errStoredDefinition)},
	})
}

// TestService_ReapproveRequiresTheCreatedForm proves the unsigned
// re-approval of a policy without a pcr condition never approves a stored
// structure a create does not store.
func TestService_ReapproveRequiresTheCreatedForm(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot",
		named(authValueBranch(), "password"),
		named(Branch{Conditions: []Condition{{Type: ConditionLocality, Localities: []uint{0, 1}}}}, "local"))
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	approve := func() error {
		_, err := f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
		return err
	}
	assertFormsRefused(t, f, key, approve, []storedForm{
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

// saveUnder stores p in tenant acme's registry under the policy name name.
func saveUnder(t *testing.T, f *fixture, name string, p *Policy) {
	t.Helper()
	key, tenant, err := f.registry.policyKey("acme", name)
	require.NoError(t, err)
	require.NoError(t, f.registry.policies.Save(f.ctx, &policyEntity{Key: key, Node: f.registry.node, Tenant: tenant, Policy: *p}))
}

// TestService_RefusesARecordOfAnotherPolicy proves the rule: a policy is
// read only from the record stored under its own name.
func TestService_RefusesARecordOfAnotherPolicy(t *testing.T) {
	f := newSimFixture(t)
	other := f.createComposite("acme", "other", authValueBranch())
	boot := f.createComposite("acme", "boot", authValueBranch())
	otherKey := f.createKey("acme", "other-signer", "other", []byte("pin"))
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	before := readScopeCounter(t, f, "acme")
	saveUnder(t, f, "boot", other)

	_, err := f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
	var stored *StoredPolicyError
	require.ErrorAs(t, err, &stored)
	assert.Equal(t, "acme", stored.Scope)
	assert.Equal(t, "boot", stored.Policy)
	require.ErrorIs(t, err, errStoredName)
	require.ErrorIs(t, f.svc.DeletePolicy(f.ctx, "acme", "boot", nil), errStoredName)
	require.NoError(t, f.sign("acme", otherKey), "the other policy keeps its index")
	require.ErrorIs(t, f.sign("acme", key), errStoredName)

	saveUnder(t, f, "boot", boot)
	assert.Equal(t, before, readScopeCounter(t, f, "acme"), "a refused approval leaves the counter alone")
	saveUnder(t, f, "boot", other)
	_, err = f.svc.RevokePolicy(f.ctx, "acme", "other")
	require.NoError(t, err)
	require.ErrorIs(t, f.sign("acme", otherKey), ErrPolicyRevoked)
}

// TestService_RevokeCompletesForAnyRecord proves the rule: a revoke by name
// moves the scope's counter and re-signs its policies whatever record the name
// holds.
func TestService_RevokeCompletesForAnyRecord(t *testing.T) {
	f := newSimFixture(t)
	other := f.createComposite("acme", "other", authValueBranch())
	boot := f.createComposite("acme", "boot", authValueBranch())
	otherKey := f.createKey("acme", "other-signer", "other", []byte("pin"))
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	require.NoError(t, f.sign("acme", key))
	before := readScopeCounter(t, f, "acme")
	saveUnder(t, f, "boot", other)

	revoked, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Equal(t, "boot", revoked.Name)
	assert.False(t, revoked.approved())
	scope, err := f.registry.Scope(f.ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, before+1, scope.Epoch)
	assert.Empty(t, scope.revokePolicy, "the revoke is complete")
	require.NoError(t, f.sign("acme", otherKey), "the other policy is re-signed")

	saveUnder(t, f, "boot", boot)
	assert.Equal(t, before+1, readScopeCounter(t, f, "acme"), "the counter moved for the revoke")
	require.Error(t, f.sign("acme", key), "an approval of an earlier epoch authorizes nothing")
}

// TestService_RepeatedRevokeOfAMisplacedRecordMovesTheCounter proves each
// revoke by a name whose record is another policy's moves the counter, since
// that record cannot tell that an earlier one completed.
func TestService_RepeatedRevokeOfAMisplacedRecordMovesTheCounter(t *testing.T) {
	f := newSimFixture(t)
	other := f.createComposite("acme", "other", authValueBranch())
	f.createComposite("acme", "boot", authValueBranch())
	otherKey := f.createKey("acme", "other-signer", "other", []byte("pin"))
	before := readScopeCounter(t, f, "acme")
	saveUnder(t, f, "boot", other)

	for i := uint64(1); i <= 2; i++ {
		_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
		require.NoError(t, err)
		scope, err := f.registry.Scope(f.ctx, "acme")
		require.NoError(t, err)
		assert.Equal(t, before+i, scope.Epoch, "revoke %d", i)
		counter, err := f.tpm.ReadCounter(tpm2.TPMHandle(scope.Counter))
		require.NoError(t, err)
		assert.Equal(t, before+i, counter, "revoke %d", i)
		renewed, err := f.svc.Policy(f.ctx, "acme", "other")
		require.NoError(t, err)
		require.Len(t, renewed.Approvals, 1)
		require.True(t, renewed.approvedAt(0))
		assert.Equal(t, before+i, renewed.Approvals[0].Epoch, "the other policy's approval is renewed")
		require.NoError(t, f.sign("acme", otherKey))
	}
}

// TestService_RevokeEndsAnExportedApprovalWhateverTheRecord proves a revoke
// invalidates an exported approval when the policy's record does not hold
// what a completed revoke leaves.
func TestService_RevokeEndsAnExportedApprovalWhateverTheRecord(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(p *Policy)
	}{
		{"the policy reference of another policy", func(p *Policy) { p.PolicyRef = pkgtpm2.PolicyRef("acme", "other") }},
		{"that reference and no approvals", func(p *Policy) {
			p.PolicyRef = pkgtpm2.PolicyRef("acme", "other")
			p.Approvals = nil
		}},
		{"that reference and a completed revoke", func(p *Policy) {
			p.PolicyRef = pkgtpm2.PolicyRef("acme", "other")
			p.revokeEpoch = p.Approvals[0].Epoch
			p.Approvals = nil
		}},
		{"no approvals and no revoke", func(p *Policy) { p.Approvals = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSimFixture(t)
			f.createPolicy("acme", "boot")
			f.createPolicy("acme", "other")
			key := f.createKey("acme", "signer", "boot", nil)
			otherKey := f.createKey("acme", "other-signer", "other", nil)
			exported := f.bindingRecord("acme", key)
			p, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			tc.change(p)
			require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", p))
			require.NoError(t, f.signOffline("acme", key, exported))
			before := readScopeCounter(t, f, "acme")

			_, err = f.svc.RevokePolicy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			assert.Equal(t, before+1, readScopeCounter(t, f, "acme"))
			require.ErrorIs(t, f.signOffline("acme", key, exported), tpm2.TPMRCPolicy)
			require.NoError(t, f.sign("acme", otherKey), "the other policy is re-signed")
		})
	}
}

// TestService_ReopenFinishesTheRevokeForAnyRecord proves the rule: an
// interrupted revoke is finished whatever record the policy's key holds.
func TestService_ReopenFinishesTheRevokeForAnyRecord(t *testing.T) {
	f := newSimFixture(t)
	other := f.createComposite("acme", "other", authValueBranch())
	f.createComposite("acme", "boot", authValueBranch())
	otherKey := f.createKey("acme", "other-signer", "other", []byte("pin"))
	before := readScopeCounter(t, f, "acme")
	scope, err := f.registry.Scope(f.ctx, "acme")
	require.NoError(t, err)
	scope.revokeEpoch, scope.revokePolicy = before+1, "boot"
	require.NoError(t, f.registry.PutScope(f.ctx, scope))
	saveUnder(t, f, "boot", other)

	f.restart()
	require.NoError(t, f.svc.SetAutoUnseal(f.ctx, "acme", "other", true), "the scope opens")
	scope, err = f.registry.Scope(f.ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, before+1, scope.Epoch, "the counter moved for the revoke")
	require.NoError(t, f.sign("acme", otherKey), "the other policy is re-signed")
}

// TestService_ResignRenewsOnlyWellFormedBranches proves a re-sign of the scope
// renews only the approvals of branches in the form a create stores, and
// completes.
func TestService_ResignRenewsOnlyWellFormedBranches(t *testing.T) {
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
	require.NoError(t, err, "the revoke completes")
	got, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.True(t, got.approvedAt(0), "the well-formed branch is re-signed")
	assert.False(t, got.approvedAt(1), "only a well-formed branch is re-signed")
}

// TestService_RevokeRenewsNoApprovalOfTheRevokedPolicy proves a re-sign renews
// no approval of the revoked policy.
func TestService_RevokeRenewsNoApprovalOfTheRevokedPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(p *Policy)
	}{
		{"stored as another policy", func(p *Policy) { p.Name = "second" }},
		{"stored under another name", func(*Policy) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSimFixture(t)
			f.createComposite("acme", "boot", authValueBranch())
			key := f.createKey("acme", "signer", "boot", []byte("pin"))
			require.NoError(t, f.sign("acme", key))
			second, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			tc.change(second)
			saveUnder(t, f, "second", second)

			_, err = f.svc.RevokePolicy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)

			// The second record's approvals are not at the scope's epoch.
			secondKey, _, err := f.registry.policyKey("acme", "second")
			require.NoError(t, err)
			loaded, found, err := load(f.ctx, f.registry.policies, secondKey)
			require.NoError(t, err)
			require.True(t, found)
			stored, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			stored.Approvals = loaded.Policy.Approvals
			require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", stored))
			require.Error(t, f.sign("acme", key), "no approval of the revoked policy was renewed")
		})
	}
}

// TestService_RotationWritesThePolicysOwnRecord proves an authority rotation
// re-signs the record stored under a policy's own name.
func TestService_RotationWritesThePolicysOwnRecord(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot", authValueBranch())
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	for _, name := range []string{"second-1", "second-2", "second-3", "second-4"} {
		second, err := f.registry.Policy(f.ctx, "acme", "boot")
		require.NoError(t, err)
		second.Description = name
		second.revoke()
		saveUnder(t, f, name, second)
	}

	_, err := f.svc.RotateAuthority(f.ctx, "acme")
	require.NoError(t, err)
	got, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Empty(t, got.Description, "the policy keeps its own record")
	require.NoError(t, f.sign("acme", key))
}

// TestService_RotationWritesTheIndexFromThePolicysName proves an authority
// rotation writes a policy's NV index from the policy's own scope and name, as
// a create does.
func TestService_RotationWritesTheIndexFromThePolicysName(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot", authValueBranch())
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	setRef := func(name string) {
		t.Helper()
		p, err := f.registry.Policy(f.ctx, "acme", "boot")
		require.NoError(t, err)
		p.PolicyRef = pkgtpm2.PolicyRef("acme", name)
		require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", p))
	}

	setRef("other")
	_, err := f.svc.RotateAuthority(f.ctx, "acme")
	require.NoError(t, err)
	setRef("boot")
	_, err = f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	require.NoError(t, f.sign("acme", key), "the index holds the policy's own reference")
}

// TestService_AutoUnsealWritesThePolicysOwnRecord proves clearing the
// auto-unseal mark of the scope's other policies writes each policy to its own
// record.
func TestService_AutoUnsealWritesThePolicysOwnRecord(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot", authValueBranch())
	f.createComposite("acme", "other", authValueBranch())
	second, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	second.Description = "second"
	second.AutoUnseal = true
	saveUnder(t, f, "second", second)

	require.NoError(t, f.svc.SetAutoUnseal(f.ctx, "acme", "other", true))
	marked, err := f.svc.AutoUnsealPolicy(f.ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, "other", marked.Name, "the mark is read from each policy's own record")
	got, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Empty(t, got.Description, "the policy keeps its own record")
}

// authorityOf returns the scope record of tenant acme.
func authorityOf(t *testing.T, f *fixture) *Scope {
	t.Helper()
	scope, err := f.registry.Scope(f.ctx, "acme")
	require.NoError(t, err)
	return scope
}

// TestService_RotationEndsEveryExportedApproval proves the rule: after a
// rotation no approval exported before it authorizes, whatever happened to
// the policy's record.
func TestService_RotationEndsEveryExportedApproval(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, f *fixture)
	}{
		{"an intact record", func(*testing.T, *fixture) {}},
		{"the record of another policy", func(t *testing.T, f *fixture) {
			other, err := f.registry.Policy(f.ctx, "acme", "other")
			require.NoError(t, err)
			saveUnder(t, f, "boot", other)
		}},
		{"no record", func(t *testing.T, f *fixture) {
			require.NoError(t, f.svc.Unassign(f.ctx, "acme", ObjectKey, "signer"))
			require.NoError(t, f.registry.DeletePolicy(f.ctx, "acme", "boot"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSimFixture(t)
			f.createPolicy("acme", "boot")
			f.createPolicy("acme", "other")
			key := f.createKey("acme", "signer", "boot", nil)
			otherKey := f.createKey("acme", "other-signer", "other", nil)
			exported := f.bindingRecord("acme", key)
			otherExported := f.bindingRecord("acme", otherKey)
			tc.damage(t, f)
			require.NoError(t, f.signOffline("acme", key, exported), "the exported approval authorizes before the rotation")

			_, err := f.svc.RotateAuthority(f.ctx, "acme")
			require.NoError(t, err)

			var rc tpm2.TPMRC
			require.ErrorAs(t, f.signOffline("acme", key, exported), &rc, "the TPM refuses the exported approval")
			require.ErrorAs(t, f.signOffline("acme", otherKey, otherExported), &rc)
			require.NoError(t, f.sign("acme", otherKey), "the intact policy authorizes")
			require.NoError(t, f.signOffline("acme", otherKey, f.bindingRecord("acme", otherKey)))
		})
	}
}

// useIndexOf stores policy boot of tenant acme with the NV index of policy
// other, and returns the record it replaced.
func useIndexOf(t *testing.T, f *fixture, other *Policy) *Policy {
	t.Helper()
	intact, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	changed := *intact
	changed.Index = other.Index
	require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", &changed))
	return intact
}

// TestService_RotationRefusesTheIndexOfAnotherPolicy proves a rotation
// refuses a record that names another policy's NV index before it changes
// anything, and completes once the record is restored.
func TestService_RotationRefusesTheIndexOfAnotherPolicy(t *testing.T) {
	f := newSimFixture(t)
	f.createPolicy("acme", "boot")
	other := f.createPolicy("acme", "other")
	key := f.createKey("acme", "signer", "boot", nil)
	otherKey := f.createKey("acme", "other-signer", "other", nil)
	exported := f.bindingRecord("acme", key)
	otherExported := f.bindingRecord("acme", otherKey)
	before, counter := authorityOf(t, f), readScopeCounter(t, f, "acme")
	intact := useIndexOf(t, f, other)

	_, err := f.svc.RotateAuthority(f.ctx, "acme")
	var stored *StoredPolicyError
	require.ErrorAs(t, err, &stored)
	assert.Equal(t, "boot", stored.Policy)
	require.ErrorIs(t, err, errStoredIndex)
	assert.Equal(t, before, authorityOf(t, f), "a refused rotation leaves the scope alone")
	assert.Equal(t, counter, readScopeCounter(t, f, "acme"))
	require.NoError(t, f.signOffline("acme", key, exported), "no index changed")
	require.NoError(t, f.signOffline("acme", otherKey, otherExported), "no index changed")

	require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", intact))
	_, err = f.svc.RotateAuthority(f.ctx, "acme")
	require.NoError(t, err)
	require.NoError(t, f.sign("acme", key))
	require.NoError(t, f.sign("acme", otherKey))
}

// TestService_ReopenedRotationKeepsTheIndexOfAnotherPolicy proves a rotation
// finished when the scope reopens writes each policy's own NV index, although
// a record came to name another policy's.
// interruptRotation starts a rotation of tenant acme's authority and leaves
// it as a crash would once the scope records it, after running progress.
func interruptRotation(t *testing.T, f *fixture, progress func(st *scopeState, scope *Scope)) {
	t.Helper()
	st, unlock, err := f.svc.lockScope("acme")
	require.NoError(t, err)
	defer unlock()
	scope, err := f.svc.loadActive(f.ctx, st, nil)
	require.NoError(t, err)
	scope.Rotating, err = f.svc.createAuthority(st, 2)
	require.NoError(t, err)
	require.NoError(t, f.registry.PutScope(f.ctx, scope))
	progress(st, scope)
}

// TestService_ReopenedRotationEndsEveryExportedApproval proves a rotation
// finished when the scope reopens ends the approvals of a policy whose record
// was lost since the rotation started, and keeps those of an intact one,
// also when a crash stopped the re-sign at the counter's new value.
func TestService_ReopenedRotationEndsEveryExportedApproval(t *testing.T) {
	for _, tc := range []struct {
		name     string
		progress func(t *testing.T, f *fixture, st *scopeState, scope *Scope)
	}{
		{"before the counter moved", func(*testing.T, *fixture, *scopeState, *Scope) {}},
		{"after the counter moved", func(t *testing.T, f *fixture, st *scopeState, scope *Scope) {
			_, err := f.svc.incrementCounter(st, scope)
			require.NoError(t, err)
		}},
		{"after a policy was re-signed", func(t *testing.T, f *fixture, st *scopeState, scope *Scope) {
			epoch, err := f.svc.incrementCounter(st, scope)
			require.NoError(t, err)
			other, err := f.registry.Policy(f.ctx, "acme", "other")
			require.NoError(t, err)
			other.Approvals, err = f.svc.approve(st, scope, other, &scope.Authority, epoch, allBranches)
			require.NoError(t, err)
			require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", other))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSimFixture(t)
			f.createPolicy("acme", "boot")
			f.createPolicy("acme", "other")
			key := f.createKey("acme", "signer", "boot", nil)
			otherKey := f.createKey("acme", "other-signer", "other", nil)
			exported := f.bindingRecord("acme", key)
			require.NoError(t, f.svc.Unassign(f.ctx, "acme", ObjectKey, "signer"))
			interruptRotation(t, f, func(st *scopeState, scope *Scope) { tc.progress(t, f, st, scope) })
			require.NoError(t, f.registry.DeletePolicy(f.ctx, "acme", "boot"))

			f.restart()
			require.NoError(t, f.sign("acme", otherKey), "the intact policy authorizes")
			scope := authorityOf(t, f)
			assert.Nil(t, scope.Rotating, "the rotation is complete")
			assert.Equal(t, uint64(2), scope.Authority.Generation)
			var rc tpm2.TPMRC
			require.ErrorAs(t, f.signOffline("acme", key, exported), &rc, "the TPM refuses the exported approval")
			require.NoError(t, f.signOffline("acme", otherKey, f.bindingRecord("acme", otherKey)))
		})
	}
}

func TestService_ReopenedRotationKeepsTheIndexOfAnotherPolicy(t *testing.T) {
	f := newSimFixture(t)
	f.createPolicy("acme", "boot")
	other := f.createPolicy("acme", "other")
	key := f.createKey("acme", "signer", "boot", nil)
	otherKey := f.createKey("acme", "other-signer", "other", nil)
	exported := f.bindingRecord("acme", key)

	interruptRotation(t, f, func(*scopeState, *Scope) {})
	useIndexOf(t, f, other)

	f.restart()
	require.NoError(t, f.sign("acme", otherKey), "the other policy keeps its index")
	assert.Nil(t, authorityOf(t, f).Rotating, "the rotation is complete")
	got, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.False(t, got.approved(), "a record naming another index holds no approval")
	var rc tpm2.TPMRC
	require.ErrorAs(t, f.signOffline("acme", key, exported), &rc, "the exported approval ends")
}

// TestService_DeleteKeepsTheIndexOfAnotherPolicy proves deleting a policy
// undefines the NV index the TPM holds for it, not the one its record names.
func TestService_DeleteKeepsTheIndexOfAnotherPolicy(t *testing.T) {
	f := newSimFixture(t)
	boot := f.createPolicy("acme", "boot")
	other := f.createPolicy("acme", "other")
	otherKey := f.createKey("acme", "other-signer", "other", nil)
	useIndexOf(t, f, other)

	require.NoError(t, f.svc.DeletePolicy(f.ctx, "acme", "boot", nil))
	require.NoError(t, f.sign("acme", otherKey), "the other policy keeps its index")
	digest, err := readPolicyIndex(f.tpm, tpm2.TPMHandle(boot.Index))
	require.NoError(t, err)
	assert.Nil(t, digest, "the deleted policy's index is undefined")
}

// TestService_ReapproveRefusesARemovedPCRBranch proves an unsigned
// re-approval cannot restore the recovery branch of a policy whose record
// lost its pcr branch: the definition signed at create names both.
func TestService_ReapproveRefusesARemovedPCRBranch(t *testing.T) {
	for _, revoke := range []bool{true, false} {
		t.Run(fmt.Sprintf("revoked %t", revoke), func(t *testing.T) {
			f := newSimFixture(t)
			f.createComposite("acme", "boot", named(pcrBranch(), "current"), named(authValueBranch(), "recovery"))
			f.createKey("acme", "signer", "boot", []byte("pin"))
			if revoke {
				_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
				require.NoError(t, err)
			}
			p, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			p.Branches = p.Branches[1:]
			p.Approvals = nil
			require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", p))
			before := readScopeCounter(t, f, "acme")

			_, err = f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
			require.ErrorIs(t, err, errStoredDefinition)
			assert.Equal(t, before, readScopeCounter(t, f, "acme"))
			got, err := f.svc.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			assert.False(t, got.approved())
		})
	}
}

// TestService_ReapproveOfAPolicyWithoutADefinition proves a policy stored
// before definitions were signed is re-approved while its approvals stand,
// and refused once it is revoked, when nothing authenticates its branches.
func TestService_ReapproveOfAPolicyWithoutADefinition(t *testing.T) {
	f := newSimFixture(t)
	p := f.createComposite("acme", "boot", authValueBranch())
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	p.definition = nil
	require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", p))

	_, err := f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	require.NoError(t, f.sign("acme", key))
	_, err = f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	_, err = f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
	require.ErrorIs(t, err, errStoredDefinition)
	require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)
}

// TestService_DefinitionSurvivesRevokeAndRotation proves a revoked policy is
// re-approved after the authority that signed its definition is replaced.
func TestService_DefinitionSurvivesRevokeAndRotation(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot", authValueBranch())
	key := f.createKey("acme", "signer", "boot", []byte("pin"))
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	_, err = f.svc.RotateAuthority(f.ctx, "acme")
	require.NoError(t, err)
	f.restart()

	_, err = f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	require.NoError(t, f.sign("acme", key))
}

// TestService_ResignDropsABranchWithDamagedValues proves a re-sign renews no
// pcr branch whose stored values do not give its approved digest, keeps the
// other branches, and lets a signed update that covers the branch restore it.
func TestService_ResignDropsABranchWithDamagedValues(t *testing.T) {
	changes := map[string]func(c *Condition){
		"another value":          func(c *Condition) { c.PCRValues = map[uint][]byte{testPCR: unknownImage[:]} },
		"a value too short":      func(c *Condition) { c.PCRValues = map[uint][]byte{testPCR: c.PCRValues[testPCR][:20]} },
		"no value":               func(c *Condition) { c.PCRValues = nil },
		"a value of another PCR": func(c *Condition) { c.PCRValues[driftPCR] = unknownImage[:] },
		"another digest":         func(c *Condition) { c.PCRDigest = unknownImage[:] },
	}
	resigns := map[string]func(f *fixture) error{
		"revoke of another policy": func(f *fixture) error {
			_, err := f.svc.RevokePolicy(f.ctx, "acme", "other")
			return err
		},
		"rotation": func(f *fixture) error {
			_, err := f.svc.RotateAuthority(f.ctx, "acme")
			return err
		},
	}
	for change, damage := range changes {
		for resign, apply := range resigns {
			t.Run(change+" "+resign, func(t *testing.T) {
				signer := newSigner(t)
				f := referenceFixture(t, signer)
				f.createComposite("acme", "boot", named(pcrBranch(), "current"), named(authValueBranch(), "recovery"))
				f.createPolicy("acme", "other")
				p, err := f.registry.Policy(f.ctx, "acme", "boot")
				require.NoError(t, err)
				damage(&p.Branches[0].Conditions[0])
				require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", p))

				require.NoError(t, apply(f), "the re-sign completes")
				got, err := f.svc.Policy(f.ctx, "acme", "boot")
				require.NoError(t, err)
				assert.False(t, got.approvedAt(0), "the damaged branch is dropped")
				assert.True(t, got.approvedAt(1), "the other branch is renewed")

				got, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "current", signedReference(t, signer, bootedImage[:]))
				require.NoError(t, err)
				assert.True(t, got.approvedAt(0), "a covering update restores the branch")
				assert.True(t, got.approvedAt(1))
			})
		}
	}
}

// TestService_ResignDropsBranchesOfOneName proves a re-sign renews neither of
// two branches that share a name, and renews the policy's other branch.
func TestService_ResignDropsBranchesOfOneName(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot", named(authValueBranch(), "a"), named(pcrBranch(), "b"), named(pcrBranch(), "c"))
	f.createPolicy("acme", "other")
	p, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	p.Branches[1].Name = "a"
	require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", p))

	_, err = f.svc.RevokePolicy(f.ctx, "acme", "other")
	require.NoError(t, err)
	got, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.False(t, got.approvedAt(0))
	assert.False(t, got.approvedAt(1))
	assert.True(t, got.approvedAt(2), "the branch with a name of its own is renewed")
}

// TestService_ListOmitsAMisplacedRecord proves the policy list takes a policy
// only from the record stored under its own name, as a read by name does.
func TestService_ListOmitsAMisplacedRecord(t *testing.T) {
	f := newSimFixture(t)
	f.createComposite("acme", "boot", authValueBranch())
	other := f.createComposite("acme", "other", authValueBranch())
	misplaced := *other
	misplaced.Description = "misplaced"
	saveUnder(t, f, "boot", &misplaced)

	listed, err := f.svc.ListPolicies(f.ctx, "acme")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "other", listed[0].Name)
	assert.Empty(t, listed[0].Description, "the policy's own record is listed")
}
