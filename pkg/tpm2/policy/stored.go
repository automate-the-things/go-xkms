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
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"slices"

	"github.com/google/go-tpm/tpm2"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

const (
	// definitionDomain starts every signed definition. Its first 32 bytes
	// stand where an approval's signed message holds a TPM policy digest, so
	// a definition's signature never serves as an approval.
	definitionDomain = "go-xkms tpmpolicy: the branches a policy was created with, v1"

	// indexPageSize is how many NV handles policyIndexes asks the TPM for per
	// TPM2_GetCapability.
	indexPageSize = 256

	// policyIndexSize is the data size of a policy NV index: the TPMT_HA of
	// one policyHashAlg digest.
	policyIndexSize = 2 + sha256.Size
)

// checkStoredPolicy refuses, with a *StoredPolicyError, a stored policy the
// authority must not approve: one whose policy reference is not its own, one
// whose branches are not in the form a create stores, or one whose branches
// the authority did not sign as the ones the policy was created with. Without
// that signature, as in a record written before definitions were signed, the
// branches restore selects must each hold an approval the authority signed at
// the scope's epoch, which covers the branch as it is stored. It is called
// before the scope's counter moves.
func (s *Service) checkStoredPolicy(st *scopeState, scope *Scope, p *Policy, restore func(i int) bool) error {
	err := checkStoredPolicyRef(st.name, p)
	if err == nil {
		err = checkStoredStructure(p.Branches)
	}
	if err != nil {
		return &StoredPolicyError{Scope: st.name, Policy: p.Name, Err: err}
	}
	if definitionSigned(scope, st.name, p) {
		return nil
	}
	counterName, err := st.tpm.TPM.NVIndexName(tpm2.TPMHandle(scope.Counter))
	if err != nil {
		return &TPMError{Scope: st.name, Op: "read counter name", Err: err}
	}
	for i := range p.Branches {
		if restore(i) && (!p.approvedAt(i) || !approvalSigned(scope, counterName, p, i, scope.Epoch)) {
			return &StoredPolicyError{Scope: st.name, Policy: p.Name, Err: errStoredDefinition}
		}
	}
	return nil
}

// definedBranch is a branch as the policy's create defined it: the values of a
// pcr condition, which an update replaces, are no part of it.
type definedBranch struct {
	Name       string
	Conditions []definedCondition
}

// definedCondition is one condition of a definedBranch.
type definedCondition struct {
	Type       ConditionType
	Bank       string
	PCRs       []uint
	Localities []uint
}

// definitionDigest returns the digest the authority signs over p's definition:
// its scope, its name, its NV index and every branch, in order.
func definitionDigest(scope string, p *Policy) ([]byte, error) {
	branches := make([]definedBranch, len(p.Branches))
	for i, b := range p.Branches {
		branches[i] = definedBranch{Name: b.Name, Conditions: make([]definedCondition, len(b.Conditions))}
		for j, c := range b.Conditions {
			branches[i].Conditions[j] = definedCondition{
				Type:       c.Type,
				Bank:       c.Bank,
				PCRs:       append([]uint{}, c.PCRs...),
				Localities: append([]uint{}, c.Localities...),
			}
		}
	}
	definition, err := json.Marshal(struct {
		Scope    string
		Policy   string
		Index    uint32
		Branches []definedBranch
	}{Scope: scope, Policy: p.Name, Index: p.Index, Branches: branches})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(append([]byte(definitionDomain), definition...))
	return digest[:], nil
}

// signDefinition records authority's signature of p's definition on p.
func (s *Service) signDefinition(st *scopeState, p *Policy, authority *Authority) error {
	digest, err := definitionDigest(st.name, p)
	if err != nil {
		return &TPMError{Scope: st.name, Op: "policy definition digest", Err: err}
	}
	attrs, err := s.authorityAttrs(st, authority.CN)
	if err != nil {
		return err
	}
	signature, err := st.tpm.TPM.SignApproval(attrs, st.tpm.Keys, digest)
	if err != nil {
		return &TPMError{Scope: st.name, Op: "sign policy definition", Err: err}
	}
	p.definition = &definitionSignature{AuthorityGeneration: authority.Generation, Signature: tpm2.Marshal(*signature)}
	return nil
}

// definitionSigned reports whether an authority of the scope signed p's
// definition as it is stored.
func definitionSigned(scope *Scope, name string, p *Policy) bool {
	if p.definition == nil {
		return false
	}
	authority, err := scope.authority(p.definition.AuthorityGeneration)
	if err != nil {
		return false
	}
	digest, err := definitionDigest(name, p)
	if err != nil {
		return false
	}
	return authoritySigned(authority, digest, p.definition.Signature)
}

// authoritySigned reports whether signature, a marshaled TPMT_SIGNATURE, is
// authority's signature of digest.
func authoritySigned(authority *Authority, digest, signature []byte) bool {
	public := tpm2.BytesAs2B[tpm2.TPMTPublic](authority.Public)
	pub, err := public.Contents()
	if err != nil {
		return false
	}
	key, err := tpm2.Pub(*pub)
	if err != nil {
		return false
	}
	ecKey, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	sig, err := tpm2.Unmarshal[tpm2.TPMTSignature](signature)
	if err != nil || sig.SigAlg != tpm2.TPMAlgECDSA {
		return false
	}
	ecc, err := sig.Signature.ECDSA()
	if err != nil {
		return false
	}
	return ecdsa.Verify(ecKey, digest, new(big.Int).SetBytes(ecc.SignatureR.Buffer), new(big.Int).SetBytes(ecc.SignatureS.Buffer))
}

// checkStoredValues refuses a branch whose pcr condition does not hold one
// value of its bank's size for each selected PCR, or whose digest is not the
// one over those values.
func checkStoredValues(b *Branch) error {
	c := branchPCRCondition(b)
	if c == nil {
		return nil
	}
	if !completeValues(c) || !bytes.Equal(pcrDigest(c.PCRs, c.PCRValues), c.PCRDigest) {
		return &InvalidBranchError{Branch: b.Name, Err: errStoredValues}
	}
	return nil
}

// checkUniqueName refuses the branch i of branches when another one has its
// name.
func checkUniqueName(branches []Branch, i int) error {
	for j := range branches {
		if j != i && branches[j].Name == branches[i].Name {
			return &InvalidBranchError{Branch: branches[i].Name, Err: ErrDuplicateBranch}
		}
	}
	return nil
}

// checkStoredPolicyRef refuses a policy whose policy reference is not the one
// its scope and name give. An approval signs the reference, so it must be
// the policy's own.
func checkStoredPolicyRef(scope string, p *Policy) error {
	if !bytes.Equal(p.PolicyRef, pkgtpm2.PolicyRef(scope, p.Name)) {
		return errStoredPolicyRef
	}
	return nil
}

// checkStoredStructure holds stored branches to the rules of a create request
// (validateBranches), and to the form it stores them in. Only a pcr
// condition holds captured PCR values.
func checkStoredStructure(branches []Branch) error {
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

// notStored reports whether err, from Registry.Policy, says that no policy of
// the requested name is stored under it.
func notStored(err error) bool {
	var invalid *InvalidNameError
	return errors.Is(err, ErrPolicyNotFound) || errors.Is(err, errStoredName) || errors.As(err, &invalid)
}

// storedPolicies returns the policies of scope, each taken only from the
// record stored under its own name; any other record is skipped and logged.
func (s *Service) storedPolicies(ctx context.Context, scope string) ([]*Policy, error) {
	policies, strays, err := s.registry.policyRecords(ctx, scope)
	if err != nil {
		return nil, err
	}
	s.logStrays(scope, strays)
	return policies, nil
}

// logStrays logs the names of policy records not stored under the name they
// hold.
func (s *Service) logStrays(scope string, strays []string) {
	if len(strays) > 0 {
		s.logger.Warn("tpmpolicy: skipped policy records not stored under the name they hold",
			slog.String("scope", scope),
			slog.Any("policies", strays))
	}
}

// policyIndexes returns the policy NV indices of the scope's TPM by the
// authorize digest each holds. It reads them from the TPM, so it finds the
// index of a policy whose record is damaged or gone. An index that is not in
// the form of a policy index, or that is undefined meanwhile, is skipped.
func (s *Service) policyIndexes(st *scopeState) (map[string][]tpm2.TPMHandle, error) {
	fail := func(err error) (map[string][]tpm2.TPMHandle, error) {
		return nil, &TPMError{Scope: st.name, Op: "read policy indices", Err: err}
	}
	out := make(map[string][]tpm2.TPMHandle)
	next := pkgtpm2.NVOwnerIndexFirst
	for {
		rsp, err := tpm2.GetCapability{
			Capability:    tpm2.TPMCapHandles,
			Property:      uint32(next),
			PropertyCount: indexPageSize,
		}.Execute(st.tpm.TPM.Transport())
		if err != nil {
			return fail(err)
		}
		handles, err := rsp.CapabilityData.Data.Handles()
		if err != nil {
			return fail(err)
		}
		for _, h := range handles.Handle {
			if h > pkgtpm2.NVOwnerIndexLast {
				return out, nil
			}
			digest, err := readPolicyIndex(st.tpm.TPM, h)
			if err != nil {
				return fail(err)
			}
			if digest != nil {
				out[string(digest)] = append(out[string(digest)], h)
			}
			next = h + 1
		}
		if !rsp.MoreData || len(handles.Handle) == 0 {
			return out, nil
		}
	}
}

// readPolicyIndex returns the authorize digest the policy NV index at h holds,
// or nil when h is not a written policy index.
func readPolicyIndex(t *pkgtpm2.TPM2, h tpm2.TPMHandle) ([]byte, error) {
	rsp, err := tpm2.NVReadPublic{NVIndex: h}.Execute(t.Transport())
	if errors.Is(err, tpm2.TPMRCHandle) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pub, err := rsp.NVPublic.Contents()
	if err != nil {
		return nil, err
	}
	a := pub.Attributes
	if a.NT != tpm2.TPMNTOrdinary || !a.AuthWrite || !a.PolicyRead || !a.Written ||
		pub.NameAlg != policyHashAlg || pub.DataSize != policyIndexSize {
		return nil, nil
	}
	alg, digest, err := t.ReadPolicyIndex(h)
	switch {
	case errors.Is(err, tpm2.TPMRCHandle), errors.Is(err, tpm2.TPMRCPolicyFail), errors.Is(err, pkgtpm2.ErrInvalidPolicyIndexContent):
		return nil, nil
	case err != nil:
		return nil, err
	case alg != policyHashAlg:
		return nil, nil
	}
	return digest, nil
}

// indexesOf returns the indices among indexes that authorize the policy name
// under the scope's authority or the one a rotation is moving to.
func indexesOf(scope *Scope, st *scopeState, indexes map[string][]tpm2.TPMHandle, name string) ([]tpm2.TPMHandle, error) {
	authorities := []*Authority{&scope.Authority}
	if scope.Rotating != nil {
		authorities = append(authorities, scope.Rotating)
	}
	var out []tpm2.TPMHandle
	for _, authority := range authorities {
		digest, err := authorizeDigest(st, name, authority)
		if err != nil {
			return nil, err
		}
		out = append(out, indexes[string(digest)]...)
	}
	return out, nil
}

// checkIndexes refuses, with a *StoredPolicyError, a scope in which a policy's
// record names an NV index that does not hold that policy's own authorization,
// such as the index of another policy. A rotation calls it before it changes
// anything.
func (s *Service) checkIndexes(ctx context.Context, st *scopeState, scope *Scope) error {
	policies, _, err := s.registry.policyRecords(ctx, st.name)
	if err != nil {
		return err
	}
	indexes, err := s.policyIndexes(st)
	if err != nil {
		return err
	}
	for _, p := range policies {
		own, err := indexesOf(scope, st, indexes, p.Name)
		if err != nil {
			return err
		}
		if !slices.Contains(own, tpm2.TPMHandle(p.Index)) {
			return &StoredPolicyError{Scope: st.name, Policy: p.Name, Err: errStoredIndex}
		}
	}
	return nil
}

// unexplainedIndex reports whether the TPM holds a policy index that
// authorizes no policy the scope's records name: one of another scope of the
// TPM, or of a policy whose record is lost.
func (s *Service) unexplainedIndex(ctx context.Context, st *scopeState, scope *Scope) (bool, error) {
	policies, names, err := s.registry.policyRecords(ctx, st.name)
	if err != nil {
		return false, err
	}
	for _, p := range policies {
		names = append(names, p.Name)
	}
	indexes, err := s.policyIndexes(st)
	if err != nil {
		return false, err
	}
	explained := make(map[tpm2.TPMHandle]bool)
	for _, name := range names {
		own, err := indexesOf(scope, st, indexes, name)
		if err != nil {
			return false, err
		}
		for _, h := range own {
			explained[h] = true
		}
	}
	for _, handles := range indexes {
		for _, h := range handles {
			if !explained[h] {
				return true, nil
			}
		}
	}
	return false, nil
}

// endUnexplainedApprovals moves the scope's counter, and re-signs its policies
// at it, when the TPM holds an index unexplainedIndex reports. A rotation
// cannot rewrite the index of a policy whose record is lost, so the counter is
// what ends the approvals exported for it. A rotation calls it before it
// completes, also when the scope reopens. A failure releases the open scope.
// The caller holds st.mu.
func (s *Service) endUnexplainedApprovals(ctx context.Context, st *scopeState, scope *Scope) error {
	unexplained, err := s.unexplainedIndex(ctx, st, scope)
	if err != nil || !unexplained {
		return err
	}
	epoch, err := s.incrementCounter(st, scope)
	if err != nil {
		return errors.Join(err, s.release(st))
	}
	_, err = s.resignAll(ctx, st, scope, epoch, nil, nil)
	return err
}
