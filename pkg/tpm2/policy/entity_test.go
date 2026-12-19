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
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// legacyEntity is the policy record as a service built before branches
// could be approved in part decodes it.
type legacyEntity struct {
	Policy struct {
		Approvals []*Approval `json:"approvals"`
	} `json:"policy"`
}

// TestPolicyEntity_PartialApprovalRefusedByAnOlderService proves a policy
// approved in part is stored so a service that reads a nil approval as a
// revoked policy fails to decode it, rather than report a revoke of it done
// while its approved branch stays redeemable; a policy approved in full or
// revoked is stored as before, and every form reads back unchanged.
func TestPolicyEntity_PartialApprovalRefusedByAnOlderService(t *testing.T) {
	approval := &Approval{Epoch: 3, AuthorityGeneration: 1, Signature: []byte{1, 2}}
	for name, tc := range map[string]struct {
		policy     *Policy
		legacyRead bool
	}{
		"partial":  {policy: twoBranchPolicy(nil, approval), legacyRead: false},
		"approved": {policy: twoBranchPolicy(approval, approval), legacyRead: true},
		"revoked":  {policy: twoBranchPolicy(nil, nil), legacyRead: true},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(&policyEntity{Key: "0/acme/boot", Tenant: "acme", Policy: *tc.policy})
			require.NoError(t, err)

			var legacy legacyEntity
			err = json.Unmarshal(data, &legacy)
			if tc.legacyRead {
				require.NoError(t, err)
			} else {
				require.Error(t, err, "an older service refuses a policy approved in part")
			}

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

// TestRegistry_StoresAPartialApproval proves a policy approved in part reads
// back from the registry approved in part.
func TestRegistry_StoresAPartialApproval(t *testing.T) {
	r := newTestRegistry(t)
	ctx := context.Background()
	p := twoBranchPolicy(nil, &Approval{Epoch: 3, Signature: []byte{1}})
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

// TestPolicyEntity_MalformedPartialApprovalIsRefused proves an approvals
// object that does not hold a policy approved in part is refused, rather
// than read as a revoked policy whose revoke would report success without
// moving the scope's counter.
func TestPolicyEntity_MalformedPartialApprovalIsRefused(t *testing.T) {
	approval := &Approval{Epoch: 3, Signature: []byte{1, 2}}
	data, err := json.Marshal(&policyEntity{Key: "0/acme/boot", Tenant: "acme", Policy: *twoBranchPolicy(nil, approval)})
	require.NoError(t, err)
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &raw))
	var policy map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw["policy"], &policy))

	for name, approvals := range map[string]string{
		"no branches":   `{}`,
		"null branches": `{"branches":null}`,
		"short":         `{"branches":[{"epoch":3}]}`,
		"long":          `{"branches":[null,{"epoch":3},{"epoch":3}]}`,
		"all revoked":   `{"branches":[null,null]}`,
		"all approved":  `{"branches":[{"epoch":3},{"epoch":3}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			policy["approvals"] = json.RawMessage(approvals)
			stored, err := json.Marshal(policy)
			require.NoError(t, err)
			raw["policy"] = stored
			malformed, err := json.Marshal(raw)
			require.NoError(t, err)
			var got policyEntity
			require.ErrorIs(t, json.Unmarshal(malformed, &got), errMalformedPartialApproval)
		})
	}
}
