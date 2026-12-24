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
	"errors"
	"log/slog"
	"slices"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// checkStoredPolicy refuses, with a *StoredPolicyError, a stored policy the
// authority must not approve: one bound to another policy, or one whose
// branches are not in the form a create stores. The registry does not
// authenticate its records and a revoked branch holds no approval, so this
// is checked before the scope's counter moves. It cannot detect an
// alteration that leaves another valid structure, such as a condition
// removed from a revoked branch.
func checkStoredPolicy(scope string, p *Policy) error {
	err := checkStoredPolicyRef(scope, p)
	if err == nil {
		err = checkStoredBranches(p.Branches)
	}
	if err != nil {
		return &StoredPolicyError{Scope: scope, Policy: p.Name, Err: err}
	}
	return nil
}

// checkStoredPolicyRef refuses a policy whose policy reference is not the one
// its scope and name give. An approval signs the reference, so one signed
// for a record holding another policy's would authorize that other policy.
func checkStoredPolicyRef(scope string, p *Policy) error {
	if !bytes.Equal(p.PolicyRef, pkgtpm2.PolicyRef(scope, p.Name)) {
		return errStoredPolicyRef
	}
	return nil
}

// checkStoredBranches holds stored branches to the rules of a create request
// (validateBranches), and to the form it stores them in. Only a pcr
// condition holds captured PCR values.
func checkStoredBranches(branches []Branch) error {
	stored := make([]Branch, len(branches))
	for i, b := range branches {
		stored[i] = Branch{Name: b.Name, Conditions: slices.Clone(b.Conditions)}
		for j := range stored[i].Conditions {
			if c := &stored[i].Conditions[j]; c.Type == ConditionPCR {
				c.PCRValues, c.PCRDigest = nil, nil
			}
		}
	}
	normalized, err := validateBranches(stored)
	if err != nil {
		return err
	}
	for i, b := range normalized {
		if !slices.EqualFunc(b.Conditions, stored[i].Conditions, sameOperands) {
			return &InvalidBranchError{Branch: b.Name, Err: errStoredCondition}
		}
	}
	return nil
}

// sameOperands reports whether a and b have the same type and operands, in
// the same order.
func sameOperands(a, b Condition) bool {
	return a.Type == b.Type && a.Bank == b.Bank &&
		slices.Equal(a.PCRs, b.PCRs) && slices.Equal(a.Localities, b.Localities)
}

// misfiled reports whether err, from Registry.Policy, says that no policy of
// the requested name is stored under it.
func misfiled(err error) bool {
	var invalid *InvalidNameError
	return errors.Is(err, ErrPolicyNotFound) || errors.Is(err, errStoredName) || errors.As(err, &invalid)
}

// storedPolicies returns the policies of scope that are to be written back,
// each once and as stored under its own name. A listed record names its
// policy itself, so a copy of a policy stored under another name lists as
// that policy: writing the copy back would replace the policy's record, and
// undo a revoke. A record with no policy stored under the name it holds is
// skipped and logged, so it never stops a revoke or a rotation.
func (s *Service) storedPolicies(ctx context.Context, scope string) ([]*Policy, error) {
	listed, err := s.registry.ListPolicies(ctx, scope)
	if err != nil {
		return nil, err
	}
	out := make([]*Policy, 0, len(listed))
	for i, l := range listed {
		if i > 0 && listed[i-1].Name == l.Name {
			continue
		}
		p, err := s.registry.Policy(ctx, scope, l.Name)
		if misfiled(err) {
			s.logger.Warn("tpmpolicy: skipped a policy record not stored under the name it holds",
				slog.String("scope", scope),
				slog.String("policy", l.Name),
				slog.Any("error", err))
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
