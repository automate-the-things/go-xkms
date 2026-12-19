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
	"encoding/json"
	"errors"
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

// partialApprovals is the stored form of the approvals of a policy approved
// in part: an object, where a policy approved in full or revoked stores an
// array. A service built before branches could be approved in part reads
// a nil entry as a revoked policy, and would report a revoke of it done
// while its approved branches stay redeemable; it fails to decode the
// object instead, so it refuses the policy.
type partialApprovals struct {
	Branches []*Approval `json:"branches"`
}

// partialPolicy is the stored form of a policy approved in part.
type partialPolicy struct {
	*Policy
	Approvals partialApprovals `json:"approvals"`
}

// MarshalJSON stores the approvals of a policy approved in part as a
// partialApprovals object, and any other policy as it is.
func (e *policyEntity) MarshalJSON() ([]byte, error) {
	if !e.Policy.partial() {
		return json.Marshal((*plainPolicyEntity)(e))
	}
	return json.Marshal(struct {
		*plainPolicyEntity
		Policy partialPolicy `json:"policy"`
	}{
		plainPolicyEntity: (*plainPolicyEntity)(e),
		Policy:            partialPolicy{Policy: &e.Policy, Approvals: partialApprovals{Branches: e.Policy.Approvals}},
	})
}

// UnmarshalJSON reads either stored form of the policy's approvals.
func (e *policyEntity) UnmarshalJSON(data []byte) error {
	wire := struct {
		*plainPolicyEntity
		Policy json.RawMessage `json:"policy"`
	}{plainPolicyEntity: (*plainPolicyEntity)(e)}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if len(wire.Policy) == 0 {
		return nil
	}
	var form struct {
		Approvals json.RawMessage `json:"approvals"`
	}
	if err := json.Unmarshal(wire.Policy, &form); err != nil {
		return err
	}
	if !bytes.HasPrefix(bytes.TrimSpace(form.Approvals), []byte("{")) {
		if err := json.Unmarshal(wire.Policy, &e.Policy); err != nil {
			return err
		}
		// A service built before branches could be approved in part reads
		// an array holding a nil entry as a revoked policy, and never
		// re-signs it: it stays revoked here too, so an upgrade does not
		// reactivate the approvals it holds.
		if slices.Contains(e.Policy.Approvals, nil) {
			e.Policy.revoke()
		}
		return nil
	}
	partial := partialPolicy{Policy: &e.Policy}
	if err := json.Unmarshal(wire.Policy, &partial); err != nil {
		return err
	}
	e.Policy.Approvals = partial.Approvals.Branches
	// Only a policy approved in part is stored in this form. Any other
	// content is refused, rather than read as a revoked policy whose revoke
	// would report success without moving the scope's counter.
	if !e.Policy.partial() {
		return errMalformedPartialApproval
	}
	return nil
}

// errMalformedPartialApproval refuses a stored policy whose approvals are an
// object but which is not approved in part.
var errMalformedPartialApproval = errors.New("tpmpolicy: a stored partial approval does not match its policy's branches")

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
