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
// predictPCRs, which also covers the SHA-1 bank). Like ReapprovePolicy, it then moves the scope's counter to its next
// epoch and re-signs every approved policy of the scope at it; the policy's
// other branches keep their values.
func (s *Service) UpdateBranch(ctx context.Context, tenant, name, branch string, corim []byte) (*Policy, error) {
	if s.referenceSigner == nil {
		return nil, ErrNoReferenceSigner
	}
	st, scope, p, unlock, err := s.lockPolicy(ctx, tenant, name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	b := p.branch(branch)
	if b == nil {
		return nil, &InvalidBranchError{Branch: branch, Err: ErrNoSuchBranch}
	}
	c := branchPCRCondition(b)
	if c == nil {
		return nil, &InvalidBranchError{Branch: branch, Err: ErrNoPCRCondition}
	}
	opts := *s.referenceSigner
	opts.Now = s.clock()
	manifest, err := refvalue.VerifySigned(corim, opts)
	if err != nil {
		return nil, &ReferenceValuesError{Op: "verify the signed CoRIM", Err: err}
	}
	values, err := s.predictPCRs(st, c, manifest)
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
	return s.resignAll(ctx, st, scope, epoch, p)
}

// UpdatePolicy is the signed form of the policy update docs/SPEC.md names: it
// updates the policy's branch named branch from the signed CoRIM corim,
// exactly as UpdateBranch does. No form of it captures live PCR values.
func (s *Service) UpdatePolicy(ctx context.Context, tenant, name, branch string, corim []byte) (*Policy, error) {
	return s.UpdateBranch(ctx, tenant, name, branch, corim)
}

// ReapprovePolicy re-approves a policy none of whose branches holds a pcr
// condition (only auth_value or locality conditions), for instance after a
// revoke: the scope's counter moves to its next epoch and every policy of
// the scope is re-signed at it, as UpdateBranch does after its CoRIM step.
// A policy with a pcr condition is refused with ErrPCRConditionNeedsReference
// in an InvalidBranchError: its values change only through UpdateBranch, so
// live PCR capture stays unreachable.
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
	return s.resignAll(ctx, st, scope, epoch, p)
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
// value. Every other PCR of c keeps the value c already approves: the CoRIM
// is the branch's reference, so it must never carry live drift of a PCR it
// does not describe into the approval. A covered set that is empty is
// refused (attestation.ErrNoReferencedPCR).
//
// A SHA-1 branch is predicted in the SHA-256 bank instead: the IANA
// named-information registry CoRIM digests use has no SHA-1 identifier, so no
// CoRIM can state SHA-1 values. The TPM extends every bank with the same
// events, so when the live SHA-256 value of each covered PCR is the one the
// signed CoRIM predicts, the platform is booted into exactly the state the
// CoRIM describes, and the covered PCRs' live SHA-1 values are that state's
// values. Otherwise the update is refused: a SHA-1 branch is updated from a
// CoRIM once the platform runs the images it registers.
func (s *Service) predictPCRs(st *scopeState, c *Condition, m *refvalue.Manifest) (map[uint][]byte, error) {
	bank, err := pkgtpm2.ParsePCRBankAlgID(c.Bank)
	if err != nil {
		return nil, &InvalidPCRBankError{Bank: c.Bank}
	}
	predictBank, predictName := bank, c.Bank
	legacy := bank == tpm2.TPMAlgSHA1
	if legacy {
		predictBank, predictName = tpm2.TPMAlgSHA256, "sha256"
	}
	predicted, err := s.predictBank(st, c.PCRs, predictBank, predictName, m)
	if err != nil {
		return nil, err
	}
	hash, err := predictBank.Hash()
	if err != nil {
		return nil, &InvalidPCRBankError{Bank: predictName}
	}
	covered, err := coveredPCRs(m, hash)
	if err != nil {
		return nil, &ReferenceValuesError{Op: "read the CoRIM's PCR coverage", Err: err}
	}
	if legacy {
		if predicted, err = sha1BankValues(st, c, predicted, covered); err != nil {
			return nil, err
		}
	}
	out := make(map[uint][]byte, len(c.PCRs))
	for _, pcr := range c.PCRs {
		if covered[pcr] {
			out[pcr] = predicted[pcr]
			continue
		}
		approved := c.PCRValues[pcr]
		if len(approved) == 0 {
			return nil, &ReferenceValuesError{
				Op:  "keep the approved value of PCR " + strconv.FormatUint(uint64(pcr), 10),
				Err: errors.New("the CoRIM does not cover the PCR and the branch approves no value for it"),
			}
		}
		out[pcr] = bytes.Clone(approved)
	}
	return out, nil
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

// sha1BankValues returns the live SHA-1 values of c's covered PCRs once the
// live SHA-256 values of the same PCRs equal predicted, the values the signed
// CoRIM predicts in that bank.
func sha1BankValues(st *scopeState, c *Condition, predicted map[uint][]byte, covered map[uint]bool) (map[uint][]byte, error) {
	var pcrs []uint
	for _, pcr := range c.PCRs {
		if covered[pcr] {
			pcrs = append(pcrs, pcr)
		}
	}
	anchor, err := readPCRs(st.tpm.TPM, st.name, "sha256", pcrs)
	if err != nil {
		return nil, err
	}
	for _, pcr := range pcrs {
		if !bytes.Equal(anchor[pcr], predicted[pcr]) {
			return nil, &ReferenceValuesError{
				Op: "update a " + c.Bank + " branch",
				Err: errors.New("the live sha256 value of PCR " + strconv.FormatUint(uint64(pcr), 10) +
					" is not the one the CoRIM predicts: boot the images it registers first"),
			}
		}
	}
	return readPCRs(st.tpm.TPM, st.name, c.Bank, pcrs)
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
