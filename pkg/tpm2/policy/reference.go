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
	"crypto"
	"crypto/sha256"
	"errors"
	"strconv"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// UpdateBranch updates the policy's branch named branch from signed
// reference values rather than the live PCRs. corim is a COSE_Sign1 signed
// CoRIM that must verify under the configured reference signer at the
// service clock's time. The values of the PCRs the CoRIM covers become those
// attestation.PredictPCRs predicts the platform will hold once the images
// the CoRIM describes are booted, every other PCR of the condition keeps its
// approved value, and the branch records the CoRIM as its Reference (see
// predictPCRs). An uncovered PCR keeps its value only while the branch holds
// an approval the policy authority signed at the scope's epoch over its
// stored values; a revoked branch, or one whose record no longer matches its
// approval, is updated only from a CoRIM that covers every PCR of the branch
// (ErrUncoveredPCRUnauthenticated). A branch in a bank signed reference
// values state no digests in (sha1) is refused (ErrPCRBankNotReferenced). Like ReapprovePolicy, it then
// moves the scope's counter to its next epoch and re-signs every approved
// branch of the scope at it, the named branch included; the policy's other
// branches keep their values, and a branch revoked with the policy, a password
// or locality recovery branch included, stays revoked: an update restores the
// named branch alone. Every update needs a signed CoRIM: no branch, and so no
// branch revoked with its policy, is re-approved without one, and an update
// naming a branch with no pcr condition is refused with ErrNoPCRCondition.
func (s *Service) UpdateBranch(ctx context.Context, tenant, name, branch string, corim []byte) (*Policy, error) {
	if s.referenceSigner == nil {
		return nil, ErrNoReferenceSigner
	}
	st, scope, p, unlock, err := s.lockPolicy(ctx, tenant, name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	idx := p.branchIndex(branch)
	if idx < 0 {
		return nil, &InvalidBranchError{Branch: branch, Err: ErrNoSuchBranch}
	}
	b := &p.Branches[idx]
	c := branchPCRCondition(b)
	if c == nil {
		return nil, &InvalidBranchError{Branch: branch, Err: ErrNoPCRCondition}
	}
	// The baseline is judged before the branch changes: only values the
	// authority signed at the scope's epoch may be carried forward.
	baseline, err := s.authenticatedValues(st, scope, p, idx, c)
	if err != nil {
		return nil, err
	}
	opts := *s.referenceSigner
	opts.Now = s.clock()
	manifest, err := refvalue.VerifySigned(corim, opts)
	if err != nil {
		return nil, &ReferenceValuesError{Op: "verify the signed CoRIM", Err: err}
	}
	values, err := s.predictPCRs(st, c, manifest, baseline)
	if err != nil {
		return nil, err
	}
	c.PCRValues = values
	c.PCRDigest = pcrDigest(c.PCRs, values)
	digest := sha256.Sum256(corim)
	b.Reference = &Reference{
		ID:      manifest.ID,
		Profile: manifest.Profile,
		Signer:  manifest.Signer,
		Digest:  digest[:],
	}
	epoch, err := s.incrementCounter(st, scope)
	if err != nil {
		return nil, err
	}
	// The named branch alone is restored: every other branch revoked with
	// the policy, a recovery branch included, stays revoked.
	return s.resignAll(ctx, st, scope, epoch, p, func(i int) bool { return i == idx })
}

// UpdatePolicy is the signed form of the policy update (docs/SPEC.md names
// it Service.UpdateBranch): it updates the policy's branch named branch from the signed CoRIM corim,
// exactly as UpdateBranch does. No form of it captures live PCR values.
func (s *Service) UpdatePolicy(ctx context.Context, tenant, name, branch string, corim []byte) (*Policy, error) {
	return s.UpdateBranch(ctx, tenant, name, branch, corim)
}

// ReapprovePolicy re-approves a policy none of whose branches holds a pcr
// condition (only auth_value or locality conditions), for instance after a
// revoke: the scope's counter moves to its next epoch and every policy of
// the scope is re-signed at it, as UpdateBranch does after its CoRIM step.
// A policy with a pcr condition is refused with ErrPCRConditionNeedsReference
// in an InvalidBranchError, its recovery branches included: a branch of
// such a policy is re-approved only by UpdateBranch from a signed CoRIM, so
// live PCR capture stays unreachable and no unsigned call restores a
// branch of it.
func (s *Service) ReapprovePolicy(ctx context.Context, tenant, name string) (*Policy, error) {
	st, scope, p, unlock, err := s.lockPolicy(ctx, tenant, name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	for i := range p.Branches {
		if branchPCRCondition(&p.Branches[i]) != nil {
			return nil, &InvalidBranchError{Branch: p.Branches[i].Name, Err: ErrPCRConditionNeedsReference}
		}
	}
	epoch, err := s.incrementCounter(st, scope)
	if err != nil {
		return nil, err
	}
	return s.resignAll(ctx, st, scope, epoch, p, allBranches)
}

// branchPCRCondition returns b's pcr condition, or nil when it has none.
func branchPCRCondition(b *Branch) *Condition {
	for i := range b.Conditions {
		if b.Conditions[i].Type == ConditionPCR {
			return &b.Conditions[i]
		}
	}
	return nil
}

// predictPCRs predicts the values of c's PCRs from m, against the scope TPM's
// live values and, on the physical TPM, its boot event log. A vTPM has no
// boot event log, so only final PCR values can update its branches.
//
// Only the PCRs m covers (a final value or a component) take a predicted
// value. Every other PCR of c keeps the value c already approves, and only
// when baseline reports that an approval the policy authority signed covers
// that value (see authenticatedValues); without one an uncovered PCR is
// refused with ErrUncoveredPCRUnauthenticated. The CoRIM is the branch's
// reference, so it must never carry live drift of a PCR it does not
// describe, nor an unauthenticated stored value, into the approval. A
// covered set that is empty is refused (attestation.ErrNoReferencedPCR).
//
// The prediction is made in c's own bank. Signed reference values state no
// SHA-1 digests (refvalue selects SHA-256, SHA-384 and SHA-512), so a sha1
// branch is refused with ErrPCRBankNotReferenced before the TPM is read:
// its banks extend independently of SHA-256, so no SHA-256 statement
// authenticates its values.
func (s *Service) predictPCRs(st *scopeState, c *Condition, m *refvalue.Manifest, baseline bool) (map[uint][]byte, error) {
	bank, err := pkgtpm2.ParsePCRBankAlgID(c.Bank)
	if err != nil {
		return nil, &InvalidPCRBankError{Bank: c.Bank}
	}
	hash, err := bank.Hash()
	if err != nil {
		return nil, &InvalidPCRBankError{Bank: c.Bank}
	}
	covered, err := coveredPCRs(m, hash)
	if errors.Is(err, refvalue.ErrUnsupportedHash) {
		return nil, &ReferenceValuesError{Op: "update a " + c.Bank + " branch", Err: errors.Join(ErrPCRBankNotReferenced, err)}
	}
	if err != nil {
		return nil, &ReferenceValuesError{Op: "read the CoRIM's PCR coverage", Err: err}
	}
	predicted, err := s.predictBank(st, c.PCRs, bank, c.Bank, m)
	if err != nil {
		return nil, err
	}
	out := make(map[uint][]byte, len(c.PCRs))
	for _, pcr := range c.PCRs {
		if covered[pcr] {
			out[pcr] = predicted[pcr]
			continue
		}
		op := "keep the approved value of PCR " + strconv.FormatUint(uint64(pcr), 10)
		if !baseline {
			return nil, &ReferenceValuesError{Op: op, Err: ErrUncoveredPCRUnauthenticated}
		}
		approved := c.PCRValues[pcr]
		if len(approved) == 0 {
			return nil, &ReferenceValuesError{
				Op:  op,
				Err: errors.New("the CoRIM does not cover the PCR and the branch approves no value for it"),
			}
		}
		out[pcr] = bytes.Clone(approved)
	}
	return out, nil
}

// authenticatedValues reports whether branch i of p (whose pcr condition is
// c) holds an approval the policy authority signed at the scope's epoch, and
// c's stored values are the ones that approval covers (the PolicyPCR digest
// it signs is the digest over them). Only then may a signed update carry an
// uncovered PCR's stored value forward: a registry record is not itself
// authenticated, and a revoked branch holds no approval at all.
func (s *Service) authenticatedValues(st *scopeState, scope *Scope, p *Policy, i int, c *Condition) (bool, error) {
	if !p.approvedAt(i) {
		return false, nil
	}
	counterName, err := st.tpm.TPM.NVIndexName(tpm2.TPMHandle(scope.Counter))
	if err != nil {
		return false, &TPMError{Scope: st.name, Op: "read counter name", Err: err}
	}
	if !approvalSigned(scope, counterName, p, i, scope.Epoch) {
		return false, nil
	}
	return bytes.Equal(pcrDigest(c.PCRs, c.PCRValues), c.PCRDigest), nil
}

// predictBank runs attestation.PredictPCRs for pcrs in bank (named name)
// against the scope TPM's live values and, on the physical TPM, its boot
// event log.
func (s *Service) predictBank(st *scopeState, pcrs []uint, bank tpm2.TPMAlgID, name string, m *refvalue.Manifest) (map[uint][]byte, error) {
	live, err := readPCRs(st.tpm.TPM, st.name, name, pcrs)
	if err != nil {
		return nil, err
	}
	current := make(map[int][]byte, len(live))
	for pcr, value := range live {
		current[int(pcr)] = value
	}
	var log *evidence.EventLog
	var logErr error
	if st.tpm.TPM == s.tpm {
		if log, err = s.eventLog(); err != nil {
			logErr = &TPMError{Scope: st.name, Op: "read the boot event log", Err: err}
		}
	}
	predicted, err := attestation.PredictPCRs(log, m, bank, current)
	if err != nil {
		return nil, &ReferenceValuesError{Op: "predict PCR values", Err: errors.Join(err, logErr)}
	}
	out := make(map[uint][]byte, len(predicted))
	for pcr, value := range predicted {
		out[uint(pcr)] = value
	}
	return out, nil
}

// coveredPCRs reports the PCRs m states a final value or a component for in
// hash.
func coveredPCRs(m *refvalue.Manifest, hash crypto.Hash) (map[uint]bool, error) {
	finals, err := m.PCRDigests(hash)
	if err != nil {
		return nil, err
	}
	components, err := m.ComponentDigests(hash)
	if err != nil {
		return nil, err
	}
	out := make(map[uint]bool, len(finals)+len(components))
	for pcr := range finals {
		out[uint(pcr)] = true
	}
	for _, c := range components {
		out[uint(c.PCR)] = true
	}
	return out, nil
}

// kernelEventLog parses the boot event log the kernel exposes for the
// physical TPM.
func (s *Service) kernelEventLog() (*evidence.EventLog, error) {
	raw, err := s.tpm.EventLog()
	if err != nil {
		return nil, err
	}
	return evidence.ParseEventLog(raw)
}
