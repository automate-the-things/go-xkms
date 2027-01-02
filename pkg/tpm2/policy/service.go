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
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/vtpm"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	// policyHashAlg is the hash of every policy index, authorize digest and
	// approved-policy session. It must equal the name algorithm of the
	// objects bound to a policy, whatever PCR bank the policy selects, and
	// every TPM this package provisions names its objects with SHA-256.
	policyHashAlg = tpm2.TPMAlgSHA256

	// maxPCR is the highest PCR index a policy may select.
	maxPCR = 23
)

// Config configures a Service.
type Config struct {
	// Registry records scopes, policies and assignments.
	Registry *Registry

	// TPM is the physical TPM: the system scope's, and every shared-mode
	// tenant's.
	TPM *pkgtpm2.TPM2

	// PlatformSRK is the physical TPM's Platform SRK: the system scope's
	// storage parent and the parent of every shared tenant's storage key.
	PlatformSRK *types.KeyAttributes

	// Keys is the physical key store: the system scope's object blobs.
	Keys store.KeyBackend

	// TenantKeys holds every tenant's object blobs, each scoped to its
	// tenant.
	TenantKeys *store.BlobStore

	// Sealer is the physical TPM's sealer; it seals each scope's secrets
	// under the platform policy.
	Sealer types.Sealer

	// VTPM configures the per-tenant vTPM supervisor. Nil makes vtpm mode
	// unavailable (ErrVTPMUnavailable). The service is the supervisor's
	// StateKeyProvider, which is why it builds the supervisor itself.
	VTPM *vtpm.Config

	// ReferenceSigner is the reference-value signer's endorsement: the
	// pinned key or the certificate roots a signed CoRIM must verify under
	// before a branch is updated from it. Its Now is ignored; Clock is used.
	// Nil makes reference-value updates unavailable (ErrNoReferenceSigner).
	ReferenceSigner *refvalue.VerifyOptions

	// EventLog reads the physical TPM's boot event log, which predicts a
	// component-measured PCR. Nil parses the log the kernel exposes for TPM.
	EventLog func() (*evidence.EventLog, error)

	// Logger receives lifecycle events. Nil uses slog.Default().
	Logger *slog.Logger

	// Clock stamps records. Nil uses time.Now.
	Clock func() time.Time
}

// Service manages named TPM policies, the registry of which object uses
// which policy, and each tenant's TPM scope. It is the TPM's
// PolicyBindingResolver and the vTPM supervisor's StateKeyProvider.
type Service struct {
	registry    *Registry
	tpm         *pkgtpm2.TPM2
	platformSRK *types.KeyAttributes
	keys        store.KeyBackend
	tenantBlobs *store.BlobStore
	sealer      types.Sealer
	vtpm        *vtpm.Manager
	logger      *slog.Logger
	clock       func() time.Time

	referenceSigner *refvalue.VerifyOptions
	eventLog        func() (*evidence.EventLog, error)

	statesMu sync.Mutex
	states   map[string]*scopeState

	// nvMu serializes NV index allocation, so concurrent scopes never pick
	// the same free index.
	nvMu sync.Mutex

	// stateKeys caches unsealed vTPM state keys by tenant; the supervisor
	// asks for one on every (re)start.
	stateKeys sync.Map
}

var (
	_ pkgtpm2.PolicyBindingResolver = (*Service)(nil)
	_ vtpm.StateKeyProvider         = (*Service)(nil)
)

// NewService returns a Service over cfg and installs it as the physical
// TPM's policy binding resolver.
func NewService(cfg Config) (*Service, error) {
	switch {
	case cfg.Registry == nil:
		return nil, ErrNilRegistry
	case cfg.TPM == nil:
		return nil, ErrNilTPM
	case cfg.PlatformSRK == nil || cfg.PlatformSRK.TPMAttributes == nil:
		return nil, ErrNilPlatformSRK
	case cfg.Keys == nil:
		return nil, ErrNilKeys
	case cfg.TenantKeys == nil:
		return nil, ErrNilTenantKeys
	case cfg.Sealer == nil:
		return nil, ErrNilSealer
	}
	s := &Service{
		registry:    cfg.Registry,
		tpm:         cfg.TPM,
		platformSRK: cfg.PlatformSRK,
		keys:        cfg.Keys,
		tenantBlobs: cfg.TenantKeys,
		sealer:      cfg.Sealer,
		logger:      cfg.Logger,
		clock:       cfg.Clock,
		states:      make(map[string]*scopeState),

		referenceSigner: cfg.ReferenceSigner,
		eventLog:        cfg.EventLog,
	}
	if s.logger == nil {
		s.logger = slog.Default()
	}
	if s.clock == nil {
		s.clock = time.Now
	}
	if s.eventLog == nil {
		s.eventLog = s.kernelEventLog
	}
	if cfg.VTPM != nil {
		manager, err := vtpm.NewManager(*cfg.VTPM, s)
		if err != nil {
			return nil, &VTPMError{Op: "configure", Err: err}
		}
		s.vtpm = manager
	}
	s.tpm.SetPolicyBindingResolver(s)
	return s, nil
}

// Close releases every open scope, stops every vTPM, and removes the service
// as the physical TPM's resolver. The Service cannot be used afterwards.
func (s *Service) Close() error {
	s.statesMu.Lock()
	states := s.states
	s.states = make(map[string]*scopeState)
	s.statesMu.Unlock()

	var errs []error
	for _, st := range states {
		st.mu.Lock()
		errs = append(errs, s.release(st))
		st.mu.Unlock()
	}
	if s.vtpm != nil {
		errs = append(errs, s.vtpm.Close())
	}
	s.tpm.SetPolicyBindingResolver(nil)
	return errors.Join(errs...)
}

// checkPolicyName refuses a name that cannot be stored and the built-in
// platform policy.
func checkPolicyName(name string) error {
	if name == PlatformPolicy {
		return ErrReservedPolicy
	}
	return validName(name)
}

// CreatePolicy creates a named policy whose pcr conditions capture the live
// PCR values of the scope's TPM: it defines and writes the policy's NV index
// to name the scope's authority, and signs the first approval of every
// branch at the scope's current epoch. With AutoUnseal, the mark moves to
// this policy.
func (s *Service) CreatePolicy(ctx context.Context, tenant string, req CreatePolicyRequest) (*Policy, error) {
	if err := checkPolicyName(req.Name); err != nil {
		return nil, err
	}
	if err := validateDescription(req.Description); err != nil {
		return nil, err
	}
	branches, err := validateBranches(req.Branches)
	if err != nil {
		return nil, err
	}
	st, unlock, err := s.lockScope(tenant)
	if err != nil {
		return nil, err
	}
	defer unlock()
	scope, err := s.loadActive(ctx, st, req.OwnerAuth)
	if err != nil {
		return nil, err
	}
	req.Branches = branches
	return s.createPolicy(ctx, st, scope, req)
}

// createPolicy creates a policy from validated req.Branches in an open
// scope. The caller holds st.mu.
func (s *Service) createPolicy(ctx context.Context, st *scopeState, scope *Scope, req CreatePolicyRequest) (_ *Policy, err error) {
	_, err = s.registry.Policy(ctx, st.name, req.Name)
	switch {
	case err == nil:
		return nil, ErrPolicyExists
	case !errors.Is(err, ErrPolicyNotFound):
		return nil, err
	}

	now := s.clock()
	p := &Policy{
		Name:        req.Name,
		Description: req.Description,
		Branches:    req.Branches,
		PolicyRef:   pkgtpm2.PolicyRef(st.name, req.Name),
		AutoUnseal:  req.AutoUnseal,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := capture(st.tpm.TPM, st.name, p); err != nil {
		return nil, err
	}

	index, err := s.defineIndex(st, func(t *pkgtpm2.TPM2, index tpm2.TPMHandle) error {
		_, err := t.DefinePolicyIndex(index, policyHashAlg, st.secrets.NVWriteAuth, st.ownerAuth(req.OwnerAuth))
		return err
	})
	if err != nil {
		return nil, err
	}
	recorded := false
	defer func() {
		if err == nil {
			return
		}
		if recorded {
			// A record that cannot be deleted keeps its index: the policy is
			// whole, and DeletePolicy removes both.
			if deleteErr := s.registry.DeletePolicy(context.WithoutCancel(ctx), st.name, p.Name); deleteErr != nil {
				err = errors.Join(err, deleteErr)
				return
			}
		}
		err = errors.Join(err, s.undefineIndex(st, index, req.OwnerAuth))
	}()
	p.Index = uint32(index)
	if p.IndexName, err = s.writePolicyIndex(st, index, p.Name, &scope.Authority); err != nil {
		return nil, err
	}
	if err := s.signDefinition(st, p, &scope.Authority); err != nil {
		return nil, err
	}
	if p.Approvals, err = s.approve(st, scope, p, &scope.Authority, scope.Epoch, allBranches); err != nil {
		return nil, err
	}
	if err := s.registry.CreatePolicy(ctx, st.name, p); err != nil {
		return nil, err
	}
	recorded = true
	if p.AutoUnseal {
		if err := s.clearAutoUnseal(ctx, st.name, p.Name); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// authorizeDigest returns what the NV index of the scope's policy name holds
// under authority: the digest of PolicyAuthorize(authority, the policy's own
// reference).
func authorizeDigest(st *scopeState, name string, authority *Authority) ([]byte, error) {
	digest, err := pkgtpm2.AuthorizeDigest(policyHashAlg, tpm2.TPM2BName{Buffer: authority.Name}, pkgtpm2.PolicyRef(st.name, name))
	if err != nil {
		return nil, &TPMError{Scope: st.name, Op: "authorize digest", Err: err}
	}
	return digest, nil
}

// writePolicyIndex writes index, the NV index of the scope's policy name, to
// name authority and the policy's own reference, and returns the index's Name
// once written.
func (s *Service) writePolicyIndex(st *scopeState, index tpm2.TPMHandle, name string, authority *Authority) ([]byte, error) {
	digest, err := authorizeDigest(st, name, authority)
	if err != nil {
		return nil, err
	}
	written, err := st.tpm.TPM.WritePolicyIndex(index, st.secrets.NVWriteAuth, digest, policyHashAlg)
	if err != nil {
		return nil, &TPMError{Scope: st.name, Op: "write policy index", Err: err}
	}
	return written.Buffer, nil
}

// approve signs, with authority, an approval of every branch i of p that
// sign selects, with the values it captured, at epoch of the scope's
// counter. The approvals are index-aligned with p.Branches; a branch sign
// does not select is left revoked (nil).
func (s *Service) approve(st *scopeState, scope *Scope, p *Policy, authority *Authority, epoch uint64, sign func(i int) bool) ([]*Approval, error) {
	t := st.tpm.TPM
	counterName, err := t.NVIndexName(tpm2.TPMHandle(scope.Counter))
	if err != nil {
		return nil, &TPMError{Scope: st.name, Op: "read counter name", Err: err}
	}
	public := tpm2.BytesAs2B[tpm2.TPMTPublic](authority.Public)
	pub, err := public.Contents()
	if err != nil {
		return nil, &TPMError{Scope: st.name, Op: "decode policy authority", Err: err}
	}
	attrs, err := s.authorityAttrs(st, authority.CN)
	if err != nil {
		return nil, err
	}

	approvals := make([]*Approval, 0, len(p.Branches))
	for i, b := range p.Branches {
		if !sign(i) {
			approvals = append(approvals, nil)
			continue
		}
		branch, err := tpmBranch(b)
		if err != nil {
			return nil, err
		}
		approved, err := pkgtpm2.ApprovedPolicyDigest(policyHashAlg, branch, counterName, epoch)
		if err != nil {
			return nil, &TPMError{Scope: st.name, Op: "approved policy digest", Err: err}
		}
		aHash, err := pkgtpm2.ApprovalDigest(pub.NameAlg, approved, p.PolicyRef)
		if err != nil {
			return nil, &TPMError{Scope: st.name, Op: "approval digest", Err: err}
		}
		signature, err := t.SignApproval(attrs, st.tpm.Keys, aHash)
		if err != nil {
			return nil, &TPMError{Scope: st.name, Op: "sign approval", Err: err}
		}
		approvals = append(approvals, &Approval{
			Epoch:               epoch,
			AuthorityGeneration: authority.Generation,
			Signature:           tpm2.Marshal(*signature),
			ApprovedAt:          s.clock(),
		})
	}
	return approvals, nil
}

// signedBranches selects the branches of p holding an approval that the
// scope's authority of its generation signed at the scope's epoch, or at
// epoch, the one a re-sign interrupted part-way signed at. Only these are
// re-signed, so neither a stored approval no authority signed nor a genuine
// one of an earlier epoch receives a fresh signature. Only an
// approval of a branch in its stored form, whose name no other branch of p
// has and whose PCR values give its PCR digest, under the policy's own
// reference, is re-signed. Any other is dropped and logged, so the re-sign
// completes.
func (s *Service) signedBranches(st *scopeState, scope *Scope, p *Policy, epoch uint64) (func(i int) bool, error) {
	counterName, err := st.tpm.TPM.NVIndexName(tpm2.TPMHandle(scope.Counter))
	if err != nil {
		return nil, &TPMError{Scope: st.name, Op: "read counter name", Err: err}
	}
	refErr := checkStoredPolicyRef(st.name, p)
	return func(i int) bool {
		if !p.approvedAt(i) {
			return false
		}
		err := refErr
		if err == nil {
			err = checkStoredStructure(p.Branches[i : i+1])
		}
		if err == nil {
			err = checkUniqueName(p.Branches, i)
		}
		if err == nil {
			err = checkStoredValues(&p.Branches[i])
		}
		if err == nil && !approvalSigned(scope, counterName, p, i, epoch) {
			err = errStoredApproval
		}
		if err == nil {
			return true
		}
		s.logger.Warn("tpmpolicy: dropped a stored approval",
			slog.String("scope", st.name),
			slog.String("policy", p.Name),
			slog.Int("branch", i),
			slog.Any("error", err))
		return false
	}, nil
}

// approvalSigned reports whether the approval of p's branch i is at the
// scope's epoch or at epoch and carries a signature of the scope's
// authority of its generation over that branch at it.
func approvalSigned(scope *Scope, counterName tpm2.TPM2BName, p *Policy, i int, epoch uint64) bool {
	approval := p.Approvals[i]
	if approval.Epoch != scope.Epoch && approval.Epoch != epoch {
		return false
	}
	authority, err := scope.authority(approval.AuthorityGeneration)
	if err != nil {
		return false
	}
	public := tpm2.BytesAs2B[tpm2.TPMTPublic](authority.Public)
	pub, err := public.Contents()
	if err != nil {
		return false
	}
	branch, err := tpmBranch(p.Branches[i])
	if err != nil {
		return false
	}
	approved, err := pkgtpm2.ApprovedPolicyDigest(policyHashAlg, branch, counterName, approval.Epoch)
	if err != nil {
		return false
	}
	aHash, err := pkgtpm2.ApprovalDigest(pub.NameAlg, approved, p.PolicyRef)
	if err != nil {
		return false
	}
	return authoritySigned(authority, aHash, approval.Signature)
}

// resignAll re-signs, at epoch and with the scope's current authority, every
// approved branch of every policy of the scope, stores them, and records
// epoch on the scope; a revoked branch stays revoked. changed, when set,
// replaces the stored policy of its name, and the branches of it that
// restore selects are approved too, even if they were revoked; it is
// returned as stored. A failure releases the open scope, so its next use
// reconciles the change. The caller holds st.mu.
func (s *Service) resignAll(ctx context.Context, st *scopeState, scope *Scope, epoch uint64, changed *Policy, restore func(i int) bool) (_ *Policy, err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, s.release(st))
		}
	}()
	policies, err := s.storedPolicies(ctx, st.name)
	if err != nil {
		return nil, err
	}
	now := s.clock()
	for _, p := range policies {
		if changed != nil && p.Name == changed.Name {
			p = changed
		} else if !p.approved() {
			continue
		}
		var signed func(i int) bool
		if signed, err = s.signedBranches(st, scope, p, epoch); err != nil {
			return nil, err
		}
		sign := signed
		if p == changed {
			sign = func(i int) bool { return restore(i) || signed(i) }
		}
		if p.Approvals, err = s.approve(st, scope, p, &scope.Authority, epoch, sign); err != nil {
			return nil, err
		}
		p.UpdatedAt = now
		if err := s.registry.UpdatePolicy(ctx, st.name, p); err != nil {
			return nil, err
		}
	}
	// The binding records are refreshed before the scope records epoch: until
	// it does, the counter is ahead of the scope's epoch, so a crash or a
	// failed write part-way is finished by reconcile.
	if err := s.refreshBindings(ctx, st); err != nil {
		return nil, err
	}
	scope.Epoch = epoch
	// A revoke the scope recorded is complete once the counter reached its
	// epoch: forgetting it keeps a later reopen from revoking the policy
	// again after it was approved anew.
	if epoch >= scope.revokeEpoch {
		scope.revokeEpoch, scope.revokePolicy = 0, ""
	}
	scope.UpdatedAt = now
	if err := s.registry.PutScope(ctx, scope); err != nil {
		return nil, err
	}
	return changed, nil
}

// incrementCounter moves the scope's revocation counter to its next epoch,
// which supersedes every approval signed so far.
func (s *Service) incrementCounter(st *scopeState, scope *Scope) (uint64, error) {
	epoch, err := st.tpm.TPM.IncrementCounter(tpm2.TPMHandle(scope.Counter), st.secrets.NVWriteAuth)
	if err != nil {
		return 0, &TPMError{Scope: st.name, Op: "increment counter", Err: err}
	}
	return epoch, nil
}

// lockPolicy locks tenant's open scope and loads its policy name.
func (s *Service) lockPolicy(ctx context.Context, tenant, name string) (*scopeState, *Scope, *Policy, func(), error) {
	if err := checkPolicyName(name); err != nil {
		return nil, nil, nil, nil, err
	}
	st, unlock, err := s.lockScope(tenant)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	scope, err := s.loadActive(ctx, st, nil)
	if err != nil {
		unlock()
		return nil, nil, nil, nil, err
	}
	p, err := s.registry.Policy(ctx, st.name, name)
	if err != nil {
		unlock()
		return nil, nil, nil, nil, err
	}
	return st, scope, p, unlock, nil
}

// RevokePolicy withdraws the approval of every branch of the policy: the
// scope's counter moves to its next epoch and every other policy is
// re-signed at it. The policy's objects then answer only to their outer
// password branch, when they have one, until it is updated. Revoking a
// revoked policy leaves it revoked; it moves the counter only to finish a
// revoke interrupted before the counter moved. A revoke completes whatever
// record the name holds (see revokeName).
func (s *Service) RevokePolicy(ctx context.Context, tenant, name string) (*Policy, error) {
	st, scope, p, unlock, err := s.lockPolicy(ctx, tenant, name)
	if errors.Is(err, errStoredName) {
		return s.revokeName(ctx, tenant, name)
	}
	if err != nil {
		return nil, err
	}
	if checkStoredPolicyRef(st.name, p) != nil {
		// The record is not the policy's own, so it does not tell whether a
		// revoke of the policy is complete.
		unlock()
		return s.revokeName(ctx, tenant, name)
	}
	defer unlock()
	// The revocation is stored before the counter moves, so a crash in
	// between cannot let reconcile re-sign the revoked policy. It records
	// the counter value the revoke moves to, so a retry of a revoke
	// interrupted before the counter moved finishes it, while a retry of a
	// completed revoke changes nothing: moving the counter again would
	// invalidate approvals of other policies exported since.
	counter, err := st.tpm.TPM.ReadCounter(tpm2.TPMHandle(scope.Counter))
	if err != nil {
		return nil, &TPMError{Scope: st.name, Op: "read counter", Err: err}
	}
	switch {
	case p.approved() || p.indeterminate || p.revokeEpoch == 0:
		// A record without approvals that names no revoke does not tell
		// whether the counter moved since its approvals were signed.
		// The scope records the revoke first, so reopening it finishes the
		// revoke without reading the scope's policies.
		scope.revokeEpoch = counter + 1
		scope.revokePolicy = p.Name
		// A failed write releases the scope, so its next use reloads the
		// stored scope and finishes any revoke it recorded.
		if err := s.registry.PutScope(ctx, scope); err != nil {
			return nil, errors.Join(err, s.release(st))
		}
		p.revoke()
		p.indeterminate = false
		p.revokeEpoch = counter + 1
		p.UpdatedAt = s.clock()
		if err := s.registry.UpdatePolicy(ctx, st.name, p); err != nil {
			return nil, errors.Join(err, s.release(st))
		}
	case counter >= p.revokeEpoch:
		// The counter moved for this revoke. When the scope has not
		// recorded the move, as when the increment's result was lost, the
		// other policies are re-signed at it.
		if counter > scope.Epoch {
			if _, err := s.resignAll(ctx, st, scope, counter, nil, nil); err != nil {
				return nil, err
			}
		}
		return p, nil
	}
	epoch, err := s.incrementCounter(st, scope)
	if err != nil {
		// The scope is released, so its next use reconciles: it finishes
		// the revoke, or re-signs at a counter that moved.
		return nil, errors.Join(err, s.release(st))
	}
	if _, err := s.resignAll(ctx, st, scope, epoch, nil, nil); err != nil {
		return nil, err
	}
	return p, nil
}

// revokeName revokes the policy name when the record stored under it is not
// that policy's own, by its name or its policy reference: the scope records
// the revoke, its counter moves to its next epoch and every policy stored
// under its own name is re-signed at it. No record tells a completed revoke
// from a new one, so every call moves the counter. The policy returned holds
// only its name and reference.
func (s *Service) revokeName(ctx context.Context, tenant, name string) (_ *Policy, err error) {
	st, unlock, err := s.lockScope(tenant)
	if err != nil {
		return nil, err
	}
	defer unlock()
	scope, err := s.loadActive(ctx, st, nil)
	if err != nil {
		return nil, err
	}
	counter, err := st.tpm.TPM.ReadCounter(tpm2.TPMHandle(scope.Counter))
	if err != nil {
		return nil, &TPMError{Scope: st.name, Op: "read counter", Err: err}
	}
	// A failure from here on releases the scope, so its next use reloads the
	// stored scope and finishes any revoke it recorded.
	defer func() {
		if err != nil {
			err = errors.Join(err, s.release(st))
		}
	}()
	scope.revokeEpoch, scope.revokePolicy = counter+1, name
	if err := s.registry.PutScope(ctx, scope); err != nil {
		return nil, err
	}
	if err := s.storeRevoked(ctx, st, scope); err != nil {
		return nil, err
	}
	epoch, err := s.incrementCounter(st, scope)
	if err != nil {
		return nil, err
	}
	if _, err := s.resignAll(ctx, st, scope, epoch, nil, nil); err != nil {
		return nil, err
	}
	return &Policy{Name: name, PolicyRef: pkgtpm2.PolicyRef(st.name, name)}, nil
}

// VerifyPolicy compares, branch by branch, the captured PCR values of the
// policy with the live ones and reports whether each branch holds an
// approval at the counter's current value. It is an advisory check; the TPM
// enforces the policy on use.
func (s *Service) VerifyPolicy(ctx context.Context, tenant, name string) (*Verification, error) {
	st, scope, p, unlock, err := s.lockPolicy(ctx, tenant, name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	counter, err := st.tpm.TPM.ReadCounter(tpm2.TPMHandle(scope.Counter))
	if err != nil {
		return nil, &TPMError{Scope: st.name, Op: "read counter", Err: err}
	}
	v := &Verification{
		Policy:   p.Name,
		Branches: make([]BranchVerification, len(p.Branches)),
		Match:    true,
		Approved: true,
	}
	for i, b := range p.Branches {
		bv, err := verifyBranch(st.tpm.TPM, st.name, b)
		if err != nil {
			return nil, err
		}
		bv.Approved = i < len(p.Approvals) && p.Approvals[i] != nil && p.Approvals[i].Epoch == counter
		v.Branches[i] = bv
		v.Match = v.Match && bv.Match
		v.Approved = v.Approved && bv.Approved
	}
	return v, nil
}

// SetDescription replaces the policy's description.
func (s *Service) SetDescription(ctx context.Context, tenant, name, description string) (*Policy, error) {
	if err := validateDescription(description); err != nil {
		return nil, err
	}
	st, _, p, unlock, err := s.lockPolicy(ctx, tenant, name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	p.Description = description
	p.UpdatedAt = s.clock()
	if err := s.registry.UpdatePolicy(ctx, st.name, p); err != nil {
		return nil, err
	}
	return p, nil
}

// DeletePolicy deletes the policy and undefines its NV index, which the TPM
// identifies: an index its record names but another policy holds stays. It
// refuses with *PolicyInUseError, listing them, while objects are assigned.
// ownerAuth authorizes the physical TPM's owner hierarchy.
func (s *Service) DeletePolicy(ctx context.Context, tenant, name string, ownerAuth []byte) error {
	st, scope, _, unlock, err := s.lockPolicy(ctx, tenant, name)
	if err != nil {
		return err
	}
	defer unlock()
	indexes, err := s.policyIndexes(st)
	if err != nil {
		return err
	}
	own, err := indexesOf(scope, st, indexes, name)
	if err != nil {
		return err
	}
	if err := s.registry.DeletePolicy(ctx, st.name, name); err != nil {
		return err
	}
	for _, index := range own {
		err = errors.Join(err, s.undefineIndex(st, index, ownerAuth))
	}
	return err
}

// Policy returns tenant's named policy.
func (s *Service) Policy(ctx context.Context, tenant, name string) (*Policy, error) {
	if err := checkPolicyName(name); err != nil {
		return nil, err
	}
	scope, err := s.requireTPM(ctx, tenant)
	if err != nil {
		return nil, err
	}
	return s.registry.Policy(ctx, scope, name)
}

// ListPolicies returns tenant's named policies, sorted by name.
func (s *Service) ListPolicies(ctx context.Context, tenant string) ([]*Policy, error) {
	scope, err := s.requireTPM(ctx, tenant)
	if err != nil {
		return nil, err
	}
	return s.storedPolicies(ctx, scope)
}

// SetAutoUnseal sets or clears the policy's auto-unseal mark. Setting it
// clears it from every other policy of the scope.
func (s *Service) SetAutoUnseal(ctx context.Context, tenant, name string, on bool) error {
	st, _, p, unlock, err := s.lockPolicy(ctx, tenant, name)
	if err != nil {
		return err
	}
	defer unlock()
	p.AutoUnseal = on
	p.UpdatedAt = s.clock()
	if err := s.registry.UpdatePolicy(ctx, st.name, p); err != nil {
		return err
	}
	if !on {
		return nil
	}
	return s.clearAutoUnseal(ctx, st.name, p.Name)
}

// clearAutoUnseal clears the auto-unseal mark of every policy of scope but
// keep.
func (s *Service) clearAutoUnseal(ctx context.Context, scope, keep string) error {
	policies, err := s.storedPolicies(ctx, scope)
	if err != nil {
		return err
	}
	for _, p := range policies {
		if p.Name == keep || !p.AutoUnseal {
			continue
		}
		p.AutoUnseal = false
		p.UpdatedAt = s.clock()
		if err := s.registry.UpdatePolicy(ctx, scope, p); err != nil {
			return err
		}
	}
	return nil
}

// AutoUnsealPolicy returns the policy of tenant's scope that carries the
// auto-unseal mark, or ErrPolicyNotFound when none does.
func (s *Service) AutoUnsealPolicy(ctx context.Context, tenant string) (*Policy, error) {
	scope, err := s.requireTPM(ctx, tenant)
	if err != nil {
		return nil, err
	}
	policies, err := s.storedPolicies(ctx, scope)
	if err != nil {
		return nil, err
	}
	for _, p := range policies {
		if p.AutoUnseal {
			return p, nil
		}
	}
	return nil, ErrPolicyNotFound
}

// RotateAuthority replaces the scope's policy authority with a new
// generation: every policy index is rewritten to name it and every current
// approval re-signed by it, so approvals by the old authority no longer
// authorize anything. No object is re-keyed. The rotation is recorded on the
// scope first, so a crash part-way is finished when the scope is next
// opened. A policy whose record names an NV index that does not hold the
// policy's own authorization is refused with *StoredPolicyError before
// anything changes. When the TPM holds a policy index that no record of the
// scope explains, the counter moves first, which ends every approval the old
// authority signed for it.
func (s *Service) RotateAuthority(ctx context.Context, tenant string) (*Scope, error) {
	st, unlock, err := s.lockScope(tenant)
	if err != nil {
		return nil, err
	}
	defer unlock()
	scope, err := s.loadActive(ctx, st, nil)
	if err != nil {
		return nil, err
	}
	if err := s.checkIndexes(ctx, st, scope); err != nil {
		return nil, err
	}
	if err := s.endUnexplainedApprovals(ctx, st, scope); err != nil {
		return nil, err
	}
	next, err := s.createAuthority(st, scope.Authority.Generation+1)
	if err != nil {
		return nil, err
	}
	scope.Rotating = next
	scope.UpdatedAt = s.clock()
	if err := s.registry.PutScope(ctx, scope); err != nil {
		return nil, err
	}
	if err := s.finishRotation(ctx, st, scope); err != nil {
		return nil, err
	}
	return scope, nil
}

// finishRotation completes the rotation to scope.Rotating: it rewrites the NV
// index of every policy the scope's records name to name the new authority,
// re-signs with it the definition of every policy and every approved branch,
// records it as the scope's authority, and deletes the old one. The TPM says
// which index is a policy's (see policyIndexes), so an index is rewritten
// although its policy's record is damaged, and no policy's reference is
// written to the index of another. Each step is safe to repeat, and a failure
// releases the open scope, so its next use finishes the rotation. The caller
// holds st.mu.
func (s *Service) finishRotation(ctx context.Context, st *scopeState, scope *Scope) (err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, s.release(st))
		}
	}()
	next := scope.Rotating
	policies, strays, err := s.registry.policyRecords(ctx, st.name)
	if err != nil {
		return err
	}
	s.logStrays(st.name, strays)
	indexes, err := s.policyIndexes(st)
	if err != nil {
		return err
	}
	for _, name := range strays {
		if _, _, err := s.rotateIndexes(st, scope, indexes, name, 0); err != nil {
			return err
		}
	}
	now := s.clock()
	for _, p := range policies {
		indexName, own, err := s.rotateIndexes(st, scope, indexes, p.Name, tpm2.TPMHandle(p.Index))
		if err != nil {
			return err
		}
		if own {
			p.IndexName = indexName
		} else {
			s.logger.Warn("tpmpolicy: dropped the approvals of a policy whose record names another index",
				slog.String("scope", st.name),
				slog.String("policy", p.Name))
			p.revoke()
		}
		if definitionSigned(scope, st.name, p) {
			if err := s.signDefinition(st, p, next); err != nil {
				return err
			}
		}
		if p.approved() {
			var signed func(i int) bool
			if signed, err = s.signedBranches(st, scope, p, scope.Epoch); err != nil {
				return err
			}
			if p.Approvals, err = s.approve(st, scope, p, next, scope.Epoch, signed); err != nil {
				return err
			}
		}
		p.UpdatedAt = now
		if err := s.registry.UpdatePolicy(ctx, st.name, p); err != nil {
			return err
		}
	}
	// The binding records are refreshed while the scope still records the
	// rotation, which resolves approvals by the new authority: a crash or a
	// failed write part-way leaves the rotation for reconcile to finish.
	if err := s.refreshBindings(ctx, st); err != nil {
		return err
	}
	old := scope.Authority
	scope.Authority = *next
	scope.Rotating = nil
	scope.UpdatedAt = now
	if err := s.registry.PutScope(ctx, scope); err != nil {
		return err
	}
	s.logger.Info("tpmpolicy: rotated policy authority",
		slog.String("scope", st.name),
		slog.Uint64("generation", scope.Authority.Generation))
	return s.deleteAuthority(st, &old)
}

// rotateIndexes writes every index of the scope's policy name, among indexes,
// to name the authority a rotation is moving to. It returns the Name of index
// and true when index is one of them.
func (s *Service) rotateIndexes(st *scopeState, scope *Scope, indexes map[string][]tpm2.TPMHandle, name string, index tpm2.TPMHandle) (indexName []byte, own bool, err error) {
	handles, err := indexesOf(scope, st, indexes, name)
	if err != nil {
		return nil, false, err
	}
	for _, h := range handles {
		written, err := s.writePolicyIndex(st, h, name, scope.Rotating)
		if err != nil {
			return nil, false, err
		}
		if h == index {
			indexName, own = written, true
		}
	}
	return indexName, own, nil
}

// PolicyIndex implements pkgtpm2.PolicyBindingResolver: the NV index objects
// bound to the named policy follow, its hash algorithm, and whether it has an
// auth_value condition.
func (s *Service) PolicyIndex(scope, name string) (pkgtpm2.PolicyIndexInfo, error) {
	if err := checkPolicyName(name); err != nil {
		return pkgtpm2.PolicyIndexInfo{}, err
	}
	p, err := s.registry.Policy(context.Background(), scope, name)
	if err != nil {
		return pkgtpm2.PolicyIndexInfo{}, err
	}
	return pkgtpm2.PolicyIndexInfo{
		Index:              tpm2.TPMHandle(p.Index),
		HashAlg:            policyHashAlg,
		AuthValueCondition: p.hasAuthValueCondition(),
	}, nil
}

// Approvals implements pkgtpm2.PolicyBindingResolver: the current approval
// of every approved branch of the named policy, in branch order, or
// ErrPolicyRevoked when none is approved. A revoked
// branch has no entry, so an object never authorizes through it, and no
// entry is nil. A record that holds a policy of another name approves
// nothing under this name and is reported as revoked. A key used through its outer password branch never asks for them.
func (s *Service) Approvals(scope, name string) ([]*pkgtpm2.PolicyApproval, error) {
	if err := checkPolicyName(name); err != nil {
		return nil, err
	}
	ctx := context.Background()
	sc, err := s.registry.Scope(ctx, scope)
	if err != nil {
		return nil, err
	}
	p, err := s.registry.Policy(ctx, scope, name)
	if errors.Is(err, errStoredName) {
		return nil, errors.Join(ErrPolicyRevoked, err)
	}
	if err != nil {
		return nil, err
	}
	if !p.approved() {
		return nil, ErrPolicyRevoked
	}
	approvals := make([]*pkgtpm2.PolicyApproval, 0, len(p.Branches))
	for i := range p.Branches {
		if !p.approvedAt(i) {
			continue
		}
		approval, err := policyApproval(sc, p, i)
		if err != nil {
			return nil, err
		}
		approvals = append(approvals, approval)
	}
	return approvals, nil
}

// policyApproval builds the session-ready form of the stored approval of
// branch i of p.
func policyApproval(scope *Scope, p *Policy, i int) (*pkgtpm2.PolicyApproval, error) {
	approval := p.Approvals[i]
	authority, err := scope.authority(approval.AuthorityGeneration)
	if err != nil {
		return nil, err
	}
	branch, err := tpmBranch(p.Branches[i])
	if err != nil {
		return nil, err
	}
	signature, err := tpm2.Unmarshal[tpm2.TPMTSignature](approval.Signature)
	if err != nil {
		return nil, &StoreError{Op: "decode", Key: p.Name, Err: err}
	}
	return &pkgtpm2.PolicyApproval{
		HashAlg:         policyHashAlg,
		Branch:          branch,
		Counter:         tpm2.TPMHandle(scope.Counter),
		Epoch:           approval.Epoch,
		PolicyRef:       p.PolicyRef,
		AuthorityPublic: tpm2.BytesAs2B[tpm2.TPMTPublic](authority.Public),
		Signature:       *signature,
		Index:           tpm2.TPMHandle(p.Index),
	}, nil
}

// authority returns the scope's authority of generation: the current one or
// the one a rotation is moving to.
func (sc *Scope) authority(generation uint64) (*Authority, error) {
	if sc.Authority.Generation == generation {
		return &sc.Authority, nil
	}
	if sc.Rotating != nil && sc.Rotating.Generation == generation {
		return sc.Rotating, nil
	}
	return nil, &UnknownAuthorityError{Scope: sc.Tenant, Generation: generation}
}

// policyOrPlatform returns policy, or the built-in platform policy for "".
func policyOrPlatform(policy string) string {
	if policy == "" {
		return PlatformPolicy
	}
	return policy
}

// Assign records that the object of kind named name was created under
// policy ("" is the platform policy), with authPolicy its authPolicy digest.
// A named policy must exist. It refuses a scope whose mode change did not
// finish, as open does: SetMode refuses a scope that holds objects, so an
// assignment would keep the change from being repeated. The scope's lock
// keeps a mode change from starting between that check and the record.
func (s *Service) Assign(ctx context.Context, tenant string, kind ObjectKind, name, policy string, authPolicy []byte) error {
	st, unlock, err := s.lockScope(tenant)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := s.requireTPM(ctx, st.name); err != nil {
		return err
	}
	// An object may be recorded before its scope exists.
	scope, err := s.registry.Scope(ctx, st.name)
	if err != nil && !errors.Is(err, ErrScopeNotFound) {
		return err
	}
	if err == nil && scope.removing {
		return &TPMError{Scope: st.name, Op: "assign", Err: errModeChangeUnfinished}
	}
	return s.registry.Assign(ctx, st.name, &Assignment{
		ObjectID:   ObjectID(kind, name),
		Kind:       kind,
		Policy:     policyOrPlatform(policy),
		AuthPolicy: authPolicy,
		CreatedAt:  s.clock(),
	})
}

// Unassign removes the object's assignment; an object with none is not an
// error.
func (s *Service) Unassign(ctx context.Context, tenant string, kind ObjectKind, name string) error {
	scope, err := s.requireTPM(ctx, tenant)
	if err != nil {
		return err
	}
	return s.registry.Unassign(ctx, scope, ObjectID(kind, name))
}

// Unassignment reads the object's assignment and returns the removal of
// exactly that one: an assignment recorded since is left alone. The removal is
// nil when the object has no assignment.
func (s *Service) Unassignment(ctx context.Context, tenant string, kind ObjectKind, name string) (remove func() error, err error) {
	scope, err := s.requireTPM(ctx, tenant)
	if err != nil {
		return nil, err
	}
	return s.registry.Unassignment(ctx, scope, ObjectID(kind, name))
}

// PolicyOf returns the object's assignment, or ErrNotAssigned.
func (s *Service) PolicyOf(ctx context.Context, tenant string, kind ObjectKind, name string) (*Assignment, error) {
	scope, err := s.requireTPM(ctx, tenant)
	if err != nil {
		return nil, err
	}
	return s.registry.PolicyOf(ctx, scope, ObjectID(kind, name))
}

// ObjectsOf returns the IDs of the objects assigned to policy ("" is the
// platform policy), sorted.
func (s *Service) ObjectsOf(ctx context.Context, tenant, policy string) ([]string, error) {
	scope, err := s.requireTPM(ctx, tenant)
	if err != nil {
		return nil, err
	}
	return s.registry.ObjectsOf(ctx, scope, policyOrPlatform(policy))
}
