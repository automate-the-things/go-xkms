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
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// UpdateBranch updates the policy's branch named branch from signed
// reference values rather than the live PCRs. corim is a COSE_Sign1 signed
// CoRIM that must verify under the configured reference signer at the
// service clock's time. The values of the PCRs the CoRIM covers become those
// attestation.PredictPCRs predicts the platform will hold once the images
// the CoRIM describes are booted, every other PCR of the condition keeps its
// approved value, and the branch records the CoRIM as its Reference (see
// predictPCRs, which also covers the SHA-1 bank). An uncovered PCR keeps its
// value only while the branch holds an approval the policy authority signed
// at the scope's epoch over its stored values; a revoked branch, or one whose
// record no longer matches its approval, is updated only from a CoRIM that
// covers every PCR of the branch (ErrUncoveredPCRUnauthenticated). A CoRIM
// that states no digests in the branch's bank is refused with
// ErrPCRBankNotReferenced. Like ReapprovePolicy, it then moves the scope's
// counter to its next epoch and re-signs every approved branch of the scope
// at it, the named branch included; the policy's other branches keep their
// values, and a branch revoked with the policy, a password or locality
// recovery branch included, stays revoked: an update restores the named
// branch alone. Every update needs a signed CoRIM: no branch, and so no
// branch revoked with its policy, is re-approved without one, and an update
// naming a branch with no pcr condition is refused with ErrNoPCRCondition.
// A stored record that is not one a create stores is refused with
// *StoredPolicyError before anything changes. policies are the cryptographic
// agility policies in force, each of which must admit the CoRIM's signature
// as a reference value, beside those of the configured signer; a nil one
// limits nothing.
func (s *Service) UpdateBranch(ctx context.Context, tenant, name, branch string, corim []byte, policies ...*cryptoagility.Policy) (*Policy, error) {
	if s.referenceSigner == nil {
		return nil, ErrNoReferenceSigner
	}
	st, scope, p, unlock, err := s.lockPolicy(ctx, tenant, name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	idx := p.branchIndex(branch)
	if err := s.checkStoredPolicy(st, scope, p, func(i int) bool { return i == idx }); err != nil {
		return nil, err
	}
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
	baseline, err := s.authenticatedValues(st, scope, p, idx)
	if err != nil {
		return nil, err
	}
	opts := *s.referenceSigner
	opts.Now = s.clock()
	manifest, err := refvalue.VerifySigned(corim, opts)
	if err != nil {
		return nil, &ReferenceValuesError{Op: "verify the signed CoRIM", Err: err}
	}
	for _, p := range policies {
		if p == nil {
			continue
		}
		judged := opts
		judged.OperatorPolicy, judged.TenantPolicy = p, nil
		if _, err := refvalue.VerifySigned(corim, judged); err != nil {
			return nil, &ReferenceValuesError{Op: "judge the signed CoRIM by the policies in force", Err: err}
		}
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
func (s *Service) UpdatePolicy(ctx context.Context, tenant, name, branch string, corim []byte, policies ...*cryptoagility.Policy) (*Policy, error) {
	return s.UpdateBranch(ctx, tenant, name, branch, corim, policies...)
}

// ReapprovePolicy re-approves a policy none of whose branches holds a pcr
// condition (only auth_value or locality conditions), for instance after a
// revoke: the scope's counter moves to its next epoch and every policy of
// the scope is re-signed at it, as UpdateBranch does after its CoRIM step.
// A policy with a pcr condition is refused with ErrPCRConditionNeedsReference
// in an InvalidBranchError, its recovery branches included: a branch of
// such a policy is re-approved only by UpdateBranch from a signed CoRIM, so
// live PCR capture stays unreachable and no unsigned call restores a
// branch of it. A stored record that is not one a create stores is refused
// with *StoredPolicyError, as by UpdateBranch.
func (s *Service) ReapprovePolicy(ctx context.Context, tenant, name string) (*Policy, error) {
	st, scope, p, unlock, err := s.lockPolicy(ctx, tenant, name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.checkStoredPolicy(st, scope, p, allBranches); err != nil {
		return nil, err
	}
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
// describe, nor an unauthenticated stored value, into the approval. A CoRIM
// that states no digest in the bank read, for any PCR, is refused with
// ErrPCRBankNotReferenced before the live values are read; one that states
// the bank but covers none of c's PCRs is refused with
// attestation.ErrNoReferencedPCR.
//
// A SHA-1 branch is predicted in the SHA-256 bank, and is updated only when
// the CoRIM also authenticates the SHA-1 bank itself (see sha1BankValues):
// the banks extend independently, so the live SHA-1 values are re-signed only
// when the CoRIM states SHA-1 values for every covered PCR and the live ones
// equal them. Otherwise the update is refused.
func (s *Service) predictPCRs(st *scopeState, c *Condition, m *refvalue.Manifest, baseline bool) (map[uint][]byte, error) {
	bank, err := pkgtpm2.ParsePCRBankAlgID(c.Bank)
	if err != nil {
		return nil, &InvalidPCRBankError{Bank: c.Bank}
	}
	predictBank, predictName := bank, c.Bank
	legacy := bank == tpm2.TPMAlgSHA1
	if legacy {
		// The branch's own bank is checked before anything is predicted: no
		// SHA-256 prediction serves a CoRIM that states no SHA-1 values.
		if _, err := statedDigests(c, m, bank); err != nil {
			return nil, err
		}
		predictBank, predictName = tpm2.TPMAlgSHA256, "sha256"
	}
	hash, err := predictBank.Hash()
	if err != nil {
		return nil, &InvalidPCRBankError{Bank: predictName}
	}
	if !statesBank(m, hash) {
		return nil, &ReferenceValuesError{Op: "read the CoRIM's " + predictName + " digests", Err: ErrPCRBankNotReferenced}
	}
	predicted, err := s.predictBank(st, c.PCRs, predictBank, predictName, m)
	if err != nil {
		return nil, err
	}
	covered, err := coveredPCRs(m, hash)
	if err != nil {
		return nil, &ReferenceValuesError{Op: "read the CoRIM's PCR coverage", Err: err}
	}
	if legacy {
		if predicted, err = sha1BankValues(st, c, m, bank, predicted, covered); err != nil {
			return nil, err
		}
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

// authenticatedValues reports whether branch i of p holds an approval the
// policy authority signed at the scope's epoch, and the stored values of its
// pcr condition are the ones that approval covers: the PolicyPCR digest it
// signs is the digest over them. Only then may a signed update carry an
// uncovered PCR's stored value forward; a revoked branch holds no approval.
func (s *Service) authenticatedValues(st *scopeState, scope *Scope, p *Policy, i int) (bool, error) {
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
	return checkStoredValues(&p.Branches[i]) == nil, nil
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

// sha1BankValues returns the live values in bank (c's bank) of c's covered
// PCRs once the signed CoRIM m authenticates that bank: m must state, in
// bank's own hash, a final value for every covered PCR, the live SHA-256
// values of those PCRs must equal predicted (the values m predicts in that
// bank), and the live values in bank must be ones m states. Banks extend
// independently, so a SHA-256 match alone never authenticates SHA-1 values;
// a CoRIM that states no SHA-1 values (refvalue selects no SHA-1 digest) is
// refused with a ReferenceValuesError.
func sha1BankValues(st *scopeState, c *Condition, m *refvalue.Manifest, bank tpm2.TPMAlgID, predicted map[uint][]byte, covered map[uint]bool) (map[uint][]byte, error) {
	var pcrs []uint
	for _, pcr := range c.PCRs {
		if covered[pcr] {
			pcrs = append(pcrs, pcr)
		}
	}
	op := "update a " + c.Bank + " branch"
	unauthenticated := errUnauthenticatedBank(c.Bank)
	stated, err := statedDigests(c, m, bank)
	if err != nil {
		return nil, err
	}
	for _, pcr := range pcrs {
		if len(stated[int(pcr)]) == 0 {
			return nil, &ReferenceValuesError{
				Op:  op,
				Err: errors.Join(unauthenticated, errors.New("it states no "+c.Bank+" value for PCR "+strconv.FormatUint(uint64(pcr), 10))),
			}
		}
	}
	anchor, err := readPCRs(st.tpm.TPM, st.name, "sha256", pcrs)
	if err != nil {
		return nil, err
	}
	for _, pcr := range pcrs {
		if !bytes.Equal(anchor[pcr], predicted[pcr]) {
			return nil, &ReferenceValuesError{
				Op: op,
				Err: errors.New("the live sha256 value of PCR " + strconv.FormatUint(uint64(pcr), 10) +
					" is not the one the CoRIM predicts: boot the images it registers first"),
			}
		}
	}
	live, err := readPCRs(st.tpm.TPM, st.name, c.Bank, pcrs)
	if err != nil {
		return nil, err
	}
	for _, pcr := range pcrs {
		if !containsDigest(stated[int(pcr)], live[pcr]) {
			return nil, &ReferenceValuesError{
				Op: op,
				Err: errors.New("the live " + c.Bank + " value of PCR " + strconv.FormatUint(uint64(pcr), 10) +
					" is not one the CoRIM states"),
			}
		}
	}
	return live, nil
}

// errUnauthenticatedBank says that a CoRIM does not authenticate bank.
func errUnauthenticatedBank(bank string) error {
	return errors.New("the CoRIM does not authenticate the " + bank + " bank")
}

// statedDigests returns the final PCR values m states in bank (c's bank), or
// a ReferenceValuesError when refvalue selects no digest of it.
func statedDigests(c *Condition, m *refvalue.Manifest, bank tpm2.TPMAlgID) (map[int][][]byte, error) {
	hash, err := bank.Hash()
	if err != nil {
		return nil, &InvalidPCRBankError{Bank: c.Bank}
	}
	stated, err := m.PCRDigests(hash)
	if errors.Is(err, refvalue.ErrUnsupportedHash) {
		err = errors.Join(ErrPCRBankNotReferenced, err)
	}
	if err != nil {
		return nil, &ReferenceValuesError{Op: "update a " + c.Bank + " branch", Err: errors.Join(errUnauthenticatedBank(c.Bank), err)}
	}
	return stated, nil
}

// containsDigest reports whether want is one of values.
func containsDigest(values [][]byte, want []byte) bool {
	for _, v := range values {
		if bytes.Equal(v, want) {
			return true
		}
	}
	return false
}

// statesBank reports whether m states a digest in hash for any PCR, as a final
// value or as a component.
func statesBank(m *refvalue.Manifest, hash crypto.Hash) bool {
	for _, rv := range m.ReferenceValues {
		for _, measurement := range rv.Measurements {
			if measurement.Key.Kind != refvalue.KeyKindUint {
				continue
			}
			for _, d := range measurement.Digests {
				if h, ok := d.Hash(); ok && h == hash {
					return true
				}
			}
		}
	}
	return false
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
