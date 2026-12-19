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
	"encoding/json"
	"slices"
)

// DatabaseName is the go-qrdb database the registry's DAOs live in. The
// composition root opens it on its datastore (xkmsd) or serves it from its
// own store (xkey's local mode) before calling NewRegistry; this package
// only names it.
const DatabaseName = "tpmpolicy"

// Entity types of the registry's DAOs.
const (
	scopeEntityType      = "tpm_scopes"
	policyEntityType     = "tpm_policies"
	assignmentEntityType = "tpm_assignments"
)

// naturalKeyField is the field every registry entity's ID is derived from.
const naturalKeyField = "Key"

// scopeEntity is a tenant's Scope record. Key is the tenant's root
// ("<tenant>/").
type scopeEntity struct {
	ID     uint64 `json:"id"`
	Key    string `json:"key"`
	Node   uint64 `json:"node"`
	Tenant string `json:"tenant"`
	Scope  Scope  `json:"scope"`
}

// EntityID returns the entity's ID.
func (e *scopeEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's ID.
func (e *scopeEntity) SetEntityID(id uint64) { e.ID = id }

// policyEntity is a tenant's named Policy and its current approval. Key is
// "<tenant>/<policy name>".
type policyEntity struct {
	ID     uint64 `json:"id"`
	Key    string `json:"key"`
	Node   uint64 `json:"node"`
	Tenant string `json:"tenant"`
	Policy Policy `json:"policy"`
}

// EntityID returns the entity's ID.
func (e *policyEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's ID.
func (e *policyEntity) SetEntityID(id uint64) { e.ID = id }

// plainPolicyEntity is policyEntity without its JSON methods.
type plainPolicyEntity policyEntity

// partialBranches holds, in the stored form of a policy approved in part,
// every branch of the policy and the approvals index-aligned with them.
type partialBranches struct {
	Branches  []Branch    `json:"branches"`
	Approvals []*Approval `json:"approvals"`
}

// partialPolicy is the stored form of a policy approved in part. Its
// branches and approvals are the approved branches alone, each with its
// approval, so a service built before branches could be approved in part,
// which reads a nil approval as a revoked policy, reads a policy approved in
// full: its revoke moves the counter, and its re-sign cannot restore the
// revoked branch, which it does not see. That service decodes the record,
// so it never fails a listing of every scope on a shared store. Partial
// holds the whole policy, which this service reads.
type partialPolicy struct {
	*Policy
	Partial *partialBranches `json:"partial,omitempty"`
}

// MarshalJSON stores a policy approved in part as a partialPolicy, and any
// other policy as it is.
func (e *policyEntity) MarshalJSON() ([]byte, error) {
	if !e.Policy.partial() {
		return json.Marshal((*plainPolicyEntity)(e))
	}
	approved := e.Policy
	approved.Branches, approved.Approvals = nil, nil
	for i := range e.Policy.Branches {
		if e.Policy.approvedAt(i) {
			approved.Branches = append(approved.Branches, e.Policy.Branches[i])
			approved.Approvals = append(approved.Approvals, e.Policy.Approvals[i])
		}
	}
	return json.Marshal(struct {
		*plainPolicyEntity
		Policy partialPolicy `json:"policy"`
	}{
		plainPolicyEntity: (*plainPolicyEntity)(e),
		Policy: partialPolicy{
			Policy:  &approved,
			Partial: &partialBranches{Branches: e.Policy.Branches, Approvals: e.Policy.Approvals},
		},
	})
}

// UnmarshalJSON reads either stored form of the policy. A record never
// fails to decode for the form of its approvals: one that would fails the
// listing of every scope.
func (e *policyEntity) UnmarshalJSON(data []byte) error {
	wire := struct {
		*plainPolicyEntity
		Policy *partialPolicy `json:"policy"`
	}{plainPolicyEntity: (*plainPolicyEntity)(e), Policy: &partialPolicy{Policy: &e.Policy}}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if policy := wire.Policy; policy != nil && policy.Partial != nil {
		e.Policy.Branches = policy.Partial.Branches
		e.Policy.Approvals = policy.Partial.Approvals
		// Only a policy approved in part is stored in this form. Any other
		// content reads as revoked: it authorizes nothing, and its revoke
		// still moves the scope's counter.
		if !e.Policy.partial() {
			e.Policy.revoke()
		}
		return nil
	}
	// A service built before branches could be approved in part reads an
	// array holding a nil entry as a revoked policy, and never re-signs it:
	// it stays revoked here too, so an upgrade does not reactivate the
	// approvals it holds.
	if slices.Contains(e.Policy.Approvals, nil) {
		e.Policy.revoke()
	}
	return nil
}

// assignmentEntity records the policy an object of a tenant uses. Key is
// "<tenant>/<object ID>".
type assignmentEntity struct {
	ID         uint64     `json:"id"`
	Key        string     `json:"key"`
	Node       uint64     `json:"node"`
	Tenant     string     `json:"tenant"`
	Assignment Assignment `json:"assignment"`
}

// EntityID returns the entity's ID.
func (e *assignmentEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's ID.
func (e *assignmentEntity) SetEntityID(id uint64) { e.ID = id }
