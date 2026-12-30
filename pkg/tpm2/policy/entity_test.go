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

package policy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/go-tpm/tpm2"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// twoBranchPolicy returns a policy of two branches, approved as approvals
// says.
func twoBranchPolicy(approvals ...*Approval) *Policy {
	p := testPolicy("boot")
	p.Branches = append(p.Branches, Branch{Name: "recovery", Conditions: []Condition{{Type: ConditionAuthValue}}})
	p.Branches[0].Name = "current"
	p.Approvals = approvals
	return p
}

// signedApproval returns an approval holding everything a signed one holds,
// at epoch 3.
func signedApproval() *Approval {
	signature := tpm2.TPMTSignature{
		SigAlg: tpm2.TPMAlgRSASSA,
		Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgRSASSA, &tpm2.TPMSSignatureRSA{
			Hash: tpm2.TPMAlgSHA256,
			Sig:  tpm2.TPM2BPublicKeyRSA{Buffer: []byte{1, 2}},
		}),
	}
	return &Approval{Epoch: 3, AuthorityGeneration: 1, Signature: tpm2.Marshal(signature)}
}

// legacyEntity is the policy record as a service built before branches
// could be approved in part decodes it: policyEntity without its JSON
// methods, whose Policy reads a nil approval as a revoked policy.
type legacyEntity = plainPolicyEntity

// TestPolicyEntity_OlderServiceReadsAPartialApprovalSafely proves a policy
// approved in part is stored so a service built before branches could be
// approved in part decodes it -- a record it cannot decode would fail its
// listing of every scope on a shared store -- and reads a revoked policy of
// every branch: it serves no approval of it and its re-sign never restores
// the revoked branch. A policy approved in full or revoked is stored as
// before, and every form reads back unchanged.
func TestPolicyEntity_OlderServiceReadsAPartialApprovalSafely(t *testing.T) {
	approval := signedApproval()
	for name, tc := range map[string]struct {
		policy         *Policy
		legacyBranches []string
		legacyApproved bool
	}{
		"partial":  {policy: twoBranchPolicy(nil, approval), legacyBranches: []string{"current", "recovery"}, legacyApproved: false},
		"approved": {policy: twoBranchPolicy(approval, approval), legacyBranches: []string{"current", "recovery"}, legacyApproved: true},
		"revoked":  {policy: twoBranchPolicy(nil, nil), legacyBranches: []string{"current", "recovery"}, legacyApproved: false},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(&policyEntity{Key: "0/acme/boot", Tenant: "acme", Policy: *tc.policy})
			require.NoError(t, err)

			var legacy legacyEntity
			require.NoError(t, json.Unmarshal(data, &legacy), "an older service decodes the record")
			var legacyNames []string
			for _, b := range legacy.Policy.Branches {
				legacyNames = append(legacyNames, b.Name)
			}
			assert.Equal(t, tc.legacyBranches, legacyNames)
			assert.Equal(t, tc.legacyApproved, !slices.Contains(legacy.Policy.Approvals, nil) &&
				len(legacy.Policy.Approvals) == len(legacy.Policy.Branches))

			var got policyEntity
			require.NoError(t, json.Unmarshal(data, &got))
			assert.Equal(t, "0/acme/boot", got.Key)
			assert.Equal(t, "acme", got.Tenant)
			require.Len(t, got.Policy.Approvals, 2)
			assert.Equal(t, tc.policy.Approvals[0] == nil, got.Policy.Approvals[0] == nil)
			assert.Equal(t, tc.policy.Approvals[1] == nil, got.Policy.Approvals[1] == nil)
			assert.Equal(t, tc.policy.Branches, got.Policy.Branches)
		})
	}
}

// TestPolicyEntity_OlderServiceBindsAgainstEveryBranch proves a service
// built before branches could be approved in part sees, in a policy
// approved in part, the auth_value condition of a revoked branch: it binds a
// new password-protected object with no outer password branch, which would
// stay usable by password after the policy is revoked.
func TestPolicyEntity_OlderServiceBindsAgainstEveryBranch(t *testing.T) {
	p := testPolicy("boot")
	p.Branches = []Branch{
		{Name: "current", Conditions: []Condition{{Type: ConditionPCR, Bank: "sha256", PCRs: []uint{7}}, {Type: ConditionAuthValue}}},
		{Name: "local", Conditions: []Condition{{Type: ConditionLocality, Localities: []uint{0}}}},
	}
	p.Approvals = []*Approval{nil, {Epoch: 3, Signature: []byte{1}}}
	require.True(t, p.partial())
	data, err := json.Marshal(&policyEntity{Key: "0/acme/boot", Tenant: "acme", Policy: *p})
	require.NoError(t, err)

	var legacy legacyEntity
	require.NoError(t, json.Unmarshal(data, &legacy))
	assert.True(t, legacy.Policy.hasAuthValueCondition(), "the revoked branch's auth_value condition is visible")
}

// TestPolicyEntity_OlderServiceWriteKeepsEveryBranch proves a service built
// before branches could be approved in part, which drops the partial field
// on its next write of the record, keeps every branch definition: after an
// upgrade each branch can still be restored by name, and the policy reads as
// revoked, authorizing nothing.
func TestPolicyEntity_OlderServiceWriteKeepsEveryBranch(t *testing.T) {
	p := twoBranchPolicy(nil, signedApproval())
	data, err := json.Marshal(&policyEntity{Key: "0/acme/boot", Tenant: "acme", Policy: *p})
	require.NoError(t, err)

	var legacy legacyEntity
	require.NoError(t, json.Unmarshal(data, &legacy))
	legacy.Policy.Description = "edited by an older service"
	rewritten, err := json.Marshal(&legacy)
	require.NoError(t, err)

	var got policyEntity
	require.NoError(t, json.Unmarshal(rewritten, &got))
	assert.Equal(t, p.Branches, got.Policy.Branches, "every branch definition survives")
	assert.Equal(t, "edited by an older service", got.Policy.Description)
	assert.False(t, got.Policy.approved())
}

// TestRegistry_StoresAPartialApproval proves a policy approved in part reads
// back from the registry approved in part.
func TestRegistry_StoresAPartialApproval(t *testing.T) {
	r := newTestRegistry(t)
	ctx := context.Background()
	p := twoBranchPolicy(nil, signedApproval())
	require.NoError(t, r.CreatePolicy(ctx, "acme", p))

	got, err := r.Policy(ctx, "acme", "boot")
	require.NoError(t, err)
	require.Len(t, got.Approvals, 2)
	assert.Nil(t, got.Approvals[0])
	require.NotNil(t, got.Approvals[1])
	assert.Equal(t, uint64(3), got.Approvals[1].Epoch)
	assert.True(t, got.partial())

	listed, err := r.ListPolicies(ctx, "acme")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.True(t, listed[0].partial())
}

// TestRegistry_MalformedPartialApprovalFailsItsPolicyAlone stores, in one
// scope, a partly approved record whose approvals do not decode, beside a
// healthy policy of another scope: listing either scope succeeds, and the
// malformed policy reads as revoked.
func TestRegistry_MalformedPartialApprovalFailsItsPolicyAlone(t *testing.T) {
	for name, malformed := range map[string]string{
		"invalid signature": `"signature":"!!"`,
		"wrong type":        `"signature":7`,
	} {
		t.Run(name, func(t *testing.T) {
			kv := qrdbsdk.NewMemoryKVStore()
			r, err := NewRegistry(dao.NewStoreFactory(kv), 0)
			require.NoError(t, err)
			ctx := context.Background()
			require.NoError(t, r.CreatePolicy(ctx, "acme", twoBranchPolicy(nil, signedApproval())))
			healthy := testPolicy("boot")
			healthy.Approvals = []*Approval{{Epoch: 3, Signature: []byte{2}}}
			require.NoError(t, r.CreatePolicy(ctx, "globex", healthy))

			signature := []byte(`"signature":"` + base64.StdEncoding.EncodeToString(signedApproval().Signature) + `"`)
			corrupted := map[string][]byte{}
			require.NoError(t, kv.Scan(ctx, "", func(key string, value []byte) error {
				if bytes.Contains(value, []byte(`"partial"`)) && bytes.Contains(value, signature) {
					corrupted[key] = bytes.Replace(value, signature, []byte(malformed), 1)
				}
				return nil
			}))
			require.Len(t, corrupted, 1, "the partly approved record is stored once")
			for key, value := range corrupted {
				require.NoError(t, kv.Put(ctx, key, value))
			}

			other, err := r.ListPolicies(ctx, "globex")
			require.NoError(t, err)
			require.Len(t, other, 1)
			assert.True(t, other[0].approved(), "the other scope's policy is unaffected")

			listed, err := r.ListPolicies(ctx, "acme")
			require.NoError(t, err)
			require.Len(t, listed, 1)
			assert.False(t, listed[0].approved(), "the malformed policy reads as revoked")
			assert.Len(t, listed[0].Approvals, len(listed[0].Branches))
		})
	}
}

// TestPolicyEntity_LegacyArrayWithARevokedEntryStaysRevoked proves an
// approvals array holding a nil entry, which a service built before
// branches could be approved in part reads as a revoked policy, is read as
// revoked: an upgrade never reactivates the approvals it holds.
func TestPolicyEntity_LegacyArrayWithARevokedEntryStaysRevoked(t *testing.T) {
	data := []byte(`{"key":"0/acme/boot","tenant":"acme","policy":{"name":"boot",` +
		`"branches":[{"name":"current","conditions":[{"type":"auth_value"}]},{"name":"recovery","conditions":[{"type":"auth_value"}]}],` +
		`"approvals":[{"epoch":3,"signature":"AQI="},null]}}`)
	var legacy legacyEntity
	require.NoError(t, json.Unmarshal(data, &legacy), "an older service reads the record")

	var got policyEntity
	require.NoError(t, json.Unmarshal(data, &got))
	require.Len(t, got.Policy.Branches, 2)
	assert.False(t, got.Policy.approved(), "the older service's revoked policy stays revoked")
	assert.False(t, got.Policy.partial())
	assert.Equal(t, []*Approval{nil, nil}, got.Policy.Approvals)
}

// TestPolicyEntity_MalformedPartialApprovalReadsRevoked proves a stored
// partial form that does not hold a policy approved in part reads as
// revoked, which authorizes nothing and whose revoke still moves the
// counter, rather than failing to decode: a record that fails to decode
// fails the listing of every scope.
func TestPolicyEntity_MalformedPartialApprovalReadsRevoked(t *testing.T) {
	approval := signedApproval()
	data, err := json.Marshal(&policyEntity{Key: "0/acme/boot", Tenant: "acme", Policy: *twoBranchPolicy(nil, approval)})
	require.NoError(t, err)
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &raw))
	var policy map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw["policy"], &policy))
	var partial map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(policy["partial"], &partial))

	for name, approvals := range map[string]string{
		"null approvals": `null`,
		"short":          `[{"epoch":3}]`,
		"long":           `[null,{"epoch":3},{"epoch":3}]`,
		"all revoked":    `[null,null]`,
		"all approved":   `[{"epoch":3},{"epoch":3}]`,
	} {
		t.Run(name, func(t *testing.T) {
			partial["approvals"] = json.RawMessage(approvals)
			stored, err := json.Marshal(partial)
			require.NoError(t, err)
			policy["partial"] = stored
			storedPolicy, err := json.Marshal(policy)
			require.NoError(t, err)
			raw["policy"] = storedPolicy
			malformed, err := json.Marshal(raw)
			require.NoError(t, err)
			var got policyEntity
			require.NoError(t, json.Unmarshal(malformed, &got))
			assert.False(t, got.Policy.approved())
			assert.True(t, got.Policy.indeterminate, "its revoke moves the counter")
			assert.Len(t, got.Policy.Approvals, len(got.Policy.Branches))
		})
	}
}

// TestPolicyEntity_IncompletePartialApprovalReadsRevoked proves a stored
// partial approval with no signature, an unreadable one or no authority
// generation reads as not approved and indeterminate, so it is never
// re-signed and its revoke moves the counter.
func TestPolicyEntity_IncompletePartialApprovalReadsRevoked(t *testing.T) {
	noAuthority := signedApproval()
	noAuthority.AuthorityGeneration = 0
	for name, approval := range map[string]*Approval{
		"no signature":         {Epoch: 3, AuthorityGeneration: 1},
		"unreadable signature": {Epoch: 3, AuthorityGeneration: 1, Signature: []byte{1, 2}},
		"no authority":         noAuthority,
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(&policyEntity{Key: "0/acme/boot", Tenant: "acme", Policy: *twoBranchPolicy(nil, approval)})
			require.NoError(t, err)
			var got policyEntity
			require.NoError(t, json.Unmarshal(data, &got))
			assert.False(t, got.Policy.approvedAt(1), "the incomplete approval is never re-signed")
			assert.False(t, got.Policy.approved())
			assert.True(t, got.Policy.indeterminate, "its revoke moves the counter")
		})
	}
}

// TestPolicyEntity_IndeterminateSurvivesAWrite: a policy read as
// indeterminate, written back by an edit that is not its revoke, still
// reads as indeterminate, so its revoke still moves the counter.
func TestPolicyEntity_IndeterminateSurvivesAWrite(t *testing.T) {
	data, err := json.Marshal(&policyEntity{Key: "0/acme/boot", Tenant: "acme", Policy: *twoBranchPolicy(nil, &Approval{Epoch: 3, AuthorityGeneration: 1})})
	require.NoError(t, err)
	var read policyEntity
	require.NoError(t, json.Unmarshal(data, &read))
	require.True(t, read.Policy.indeterminate)

	read.Policy.Description = "edited"
	data, err = json.Marshal(&read)
	require.NoError(t, err)
	var got policyEntity
	require.NoError(t, json.Unmarshal(data, &got))
	assert.Equal(t, "edited", got.Policy.Description)
	assert.False(t, got.Policy.approved())
	assert.True(t, got.Policy.indeterminate, "its revoke still moves the counter")

	got.Policy.indeterminate = false
	data, err = json.Marshal(&got)
	require.NoError(t, err)
	var revoked policyEntity
	require.NoError(t, json.Unmarshal(data, &revoked))
	assert.False(t, revoked.Policy.indeterminate, "a revoke clears the mark")
}

// TestScopeEntity_EveryReadKeepsTheRecordedRevoke proves the revoke a scope
// records is written and read by the record itself, so a path that loads
// the record other than Registry.Scope, a listing say, and writes it back
// never clears a pending revoke.
func TestScopeEntity_EveryReadKeepsTheRecordedRevoke(t *testing.T) {
	scope := Scope{Tenant: "acme", Epoch: 3}
	scope.revokeEpoch, scope.revokePolicy = 4, "boot"
	scope.removing = true
	data, err := json.Marshal(&scopeEntity{Key: "0/acme/", Tenant: "acme", Scope: scope})
	require.NoError(t, err)

	var read scopeEntity
	require.NoError(t, json.Unmarshal(data, &read))
	assert.Equal(t, uint64(4), read.Scope.revokeEpoch)
	assert.Equal(t, "boot", read.Scope.revokePolicy)
	assert.True(t, read.Scope.removing)

	rewritten, err := json.Marshal(&read)
	require.NoError(t, err)
	var got scopeEntity
	require.NoError(t, json.Unmarshal(rewritten, &got))
	assert.Equal(t, uint64(4), got.Scope.revokeEpoch)
	assert.Equal(t, "boot", got.Scope.revokePolicy)
	assert.True(t, got.Scope.removing)
}

// TestRegistry_AnotherNodeNeverTouchesAPartialApproval proves a policy
// approved in part is read and written by the node that holds it alone: a
// node of an earlier release sharing the store in a rolling upgrade, a
// registry of another node ID here, never reads it, so it never serves or
// revokes it, and its writes under the same tenant and policy names leave
// it approved in part.
func TestRegistry_AnotherNodeNeverTouchesAPartialApproval(t *testing.T) {
	ctx := context.Background()
	factory := testutil.NewMemoryDAOFactory()
	upgraded, err := NewRegistry(factory, 1)
	require.NoError(t, err)
	older, err := NewRegistry(factory, 2)
	require.NoError(t, err)
	require.NoError(t, upgraded.PutScope(ctx, &Scope{Tenant: "acme", Epoch: 3}))
	require.NoError(t, upgraded.CreatePolicy(ctx, "acme", twoBranchPolicy(nil, signedApproval())))

	_, err = older.Policy(ctx, "acme", "boot")
	require.ErrorIs(t, err, ErrPolicyNotFound)
	listed, err := older.ListPolicies(ctx, "acme")
	require.NoError(t, err)
	assert.Empty(t, listed)

	require.NoError(t, older.PutScope(ctx, &Scope{Tenant: "acme", Epoch: 9}))
	require.NoError(t, older.CreatePolicy(ctx, "acme", twoBranchPolicy(nil, nil)))

	got, err := upgraded.Policy(ctx, "acme", "boot")
	require.NoError(t, err)
	assert.True(t, got.partial(), "the other node's writes leave the policy approved in part")
	scope, err := upgraded.Scope(ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, uint64(3), scope.Epoch)
}
