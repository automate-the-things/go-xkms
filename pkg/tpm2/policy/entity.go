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

	"github.com/google/go-tpm/tpm2"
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

	// RevokeEpoch stores Scope's revokeEpoch.
	RevokeEpoch uint64 `json:"revoke_epoch,omitempty"`

	// RevokePolicy stores Scope's revokePolicy.
	RevokePolicy string `json:"revoke_policy,omitempty"`

	// Removing stores Scope's removing.
	Removing bool `json:"removing,omitempty"`
}

// EntityID returns the entity's ID.
func (e *scopeEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's ID.
func (e *scopeEntity) SetEntityID(id uint64) { e.ID = id }

// plainScopeEntity is scopeEntity without its JSON methods.
type plainScopeEntity scopeEntity

// MarshalJSON stores the scope with the revoke it records, so every write
// of the record keeps it.
func (e *scopeEntity) MarshalJSON() ([]byte, error) {
	plain := plainScopeEntity(*e)
	plain.RevokeEpoch = e.Scope.revokeEpoch
	plain.RevokePolicy = e.Scope.revokePolicy
	plain.Removing = e.Scope.removing
	return json.Marshal(&plain)
}

// UnmarshalJSON reads the scope with the revoke it records, so every read
// of the record, a listing included, gets it.
func (e *scopeEntity) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, (*plainScopeEntity)(e)); err != nil {
		return err
	}
	e.Scope.revokeEpoch = e.RevokeEpoch
	e.Scope.revokePolicy = e.RevokePolicy
	e.Scope.removing = e.Removing
	return nil
}

// policyEntity is a tenant's named Policy and its current approval. Key is
// "<tenant>/<policy name>".
type policyEntity struct {
	ID     uint64 `json:"id"`
	Key    string `json:"key"`
	Node   uint64 `json:"node"`
	Tenant string `json:"tenant"`
	Policy Policy `json:"policy"`

	// RevokeEpoch stores Policy's revokeEpoch.
	RevokeEpoch uint64 `json:"revoke_epoch,omitempty"`

	// Definition stores Policy's definition.
	Definition *definitionSignature `json:"definition,omitempty"`
}

// EntityID returns the entity's ID.
func (e *policyEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's ID.
func (e *policyEntity) SetEntityID(id uint64) { e.ID = id }

// plainPolicyEntity is policyEntity without its JSON methods.
type plainPolicyEntity policyEntity

// partialBranches holds, in the stored form of a policy approved in part,
// the approvals index-aligned with the policy's branches.
type partialBranches struct {
	Approvals []*Approval `json:"approvals"`
}

// partialPolicy is the stored form of a policy approved in part. Its
// branches are every branch of the policy and it holds no approvals, so a
// service built before branches could be approved in part reads a revoked
// policy of the whole structure: it serves no approval of it, binds a new
// object to it knowing every condition of every branch, and its write of
// the record keeps every branch definition. That service decodes the
// record, so it never fails a listing of every scope on a shared store.
// Partial holds the approvals, which this service reads.
type partialPolicy struct {
	*Policy
	Partial *partialBranches `json:"partial,omitempty"`
}

// storedPartialPolicy is partialPolicy as UnmarshalJSON reads it, with
// Partial undecoded.
type storedPartialPolicy struct {
	*Policy
	Partial json.RawMessage `json:"partial,omitempty"`
}

// MarshalJSON stores a policy approved in part, or read as indeterminate, as
// a partialPolicy, and any other policy as it is.
func (e *policyEntity) MarshalJSON() ([]byte, error) {
	plain := plainPolicyEntity(*e)
	plain.RevokeEpoch = e.Policy.revokeEpoch
	plain.Definition = e.Policy.definition
	var partial *partialBranches
	switch {
	case e.Policy.partial():
		partial = &partialBranches{Approvals: e.Policy.Approvals}
	case e.Policy.indeterminate && !e.Policy.approved():
		// A policy read as indeterminate keeps that mark, holding no
		// approval, through any write but its revoke: approvals of it may
		// have been exported, so its revoke still moves the counter.
		partial = &partialBranches{}
	default:
		return json.Marshal(&plain)
	}
	revoked := e.Policy
	revoked.Approvals = nil
	return json.Marshal(struct {
		*plainPolicyEntity
		Policy partialPolicy `json:"policy"`
	}{
		plainPolicyEntity: &plain,
		Policy: partialPolicy{
			Policy:  &revoked,
			Partial: partial,
		},
	})
}

// UnmarshalJSON reads either stored form of the policy. A record never
// fails to decode for the form of its approvals: one that would fails the
// listing of every scope.
func (e *policyEntity) UnmarshalJSON(data []byte) error {
	wire := struct {
		*plainPolicyEntity
		Policy *storedPartialPolicy `json:"policy"`
	}{plainPolicyEntity: (*plainPolicyEntity)(e), Policy: &storedPartialPolicy{Policy: &e.Policy}}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	e.Policy.revokeEpoch = e.RevokeEpoch
	e.Policy.definition = e.Definition
	if policy := wire.Policy; policy != nil && len(policy.Partial) > 0 && string(policy.Partial) != "null" {
		// The approvals are decoded apart, so a malformed one fails this
		// policy alone: it reads as revoked.
		var partial partialBranches
		if err := json.Unmarshal(policy.Partial, &partial); err != nil {
			e.Policy.revokeIndeterminate()
			return nil
		}
		e.Policy.Approvals = partial.Approvals
		// Only a policy approved in part, every approval of it complete, is
		// stored in this form. Any other content reads as revoked: it
		// authorizes nothing and is never re-signed, and its revoke still
		// moves the scope's counter.
		if !e.Policy.partial() || slices.ContainsFunc(e.Policy.Approvals, incomplete) {
			e.Policy.revokeIndeterminate()
		}
		return nil
	}
	// A service built before branches could be approved in part reads an
	// array holding a nil entry as a revoked policy, and never re-signs it:
	// it stays revoked here too, so an upgrade does not reactivate the
	// approvals it holds.
	if slices.Contains(e.Policy.Approvals, nil) {
		if slices.ContainsFunc(e.Policy.Approvals, func(a *Approval) bool { return a != nil }) {
			e.Policy.revokeIndeterminate()
		} else {
			e.Policy.revoke()
		}
	}
	return nil
}

// revokeIndeterminate reads p as revoked when its stored approvals cannot be
// trusted: approvals of it may have been exported, so its revoke moves the
// scope's counter.
func (p *Policy) revokeIndeterminate() {
	p.revoke()
	p.indeterminate = true
}

// incomplete reports whether a is an approval lacking what a signed one
// holds: its authority generation, or a signature the TPM reads.
func incomplete(a *Approval) bool {
	if a == nil {
		return false
	}
	if a.AuthorityGeneration == 0 {
		return true
	}
	_, err := tpm2.Unmarshal[tpm2.TPMTSignature](a.Signature)
	return err != nil
}

// assignmentEntity records the policy an object of a tenant uses. Key is
// "<tenant>/<object ID>". Stamp is new with every write, so a stored
// assignment differs from every other one that was ever stored under its key,
// also from one with the same policy; one written before the stamp existed has
// none.
type assignmentEntity struct {
	ID         uint64     `json:"id"`
	Key        string     `json:"key"`
	Node       uint64     `json:"node"`
	Tenant     string     `json:"tenant"`
	Assignment Assignment `json:"assignment"`
	Stamp      string     `json:"stamp,omitempty"`
}

// EntityID returns the entity's ID.
func (e *assignmentEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's ID.
func (e *assignmentEntity) SetEntityID(id uint64) { e.ID = id }
