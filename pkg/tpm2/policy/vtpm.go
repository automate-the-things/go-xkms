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
	"fmt"
	"strconv"
	"strings"

	"github.com/google/go-tpm/tpm2"
	xscope "github.com/jeremyhahn/go-xkms/pkg/scope"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/vtpm"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	// stateKeyCNPrefix names the sealed object, in the system scope, that
	// holds a tenant's vTPM state key.
	stateKeyCNPrefix = "vtpm-state-"

	// instanceStateKeyCNPrefix names the sealed object, in the system
	// scope, that holds a named vTPM instance's state key. The instance ID
	// carries a ':' no object name may hold, so the key is named after the
	// instance's name, under a prefix no tenant key name starts with.
	instanceStateKeyCNPrefix = "vtpm-instance-state-"
)

// openVTPM starts st's vTPM, connects to it, provisions it on its first
// start, and sets st.tpm. The caller holds st.mu.
func (s *Service) openVTPM(ctx context.Context, st *scopeState) (err error) {
	if s.vtpm == nil {
		return ErrVTPMUnavailable
	}
	if err := s.vtpm.Start(ctx, st.name); err != nil {
		return &VTPMError{Tenant: st.name, Op: "start", Err: err}
	}
	socket, err := s.vtpm.Transport(st.name)
	if err != nil {
		return &VTPMError{Tenant: st.name, Op: "connect", Err: err}
	}
	conn := socket
	defer func() {
		if err != nil {
			err = errors.Join(err, conn.Close())
		}
	}()
	keys, err := s.tenantKeys(st.name)
	if err != nil {
		return err
	}

	// The vTPM has the physical TPM's profile: the same EK, SRK and
	// platform-PCR configuration, reached over the vTPM's own connection.
	cfg := *s.tpm.Config()
	cfg.UseSimulator = false
	opened, err := pkgtpm2.NewTPM2(&pkgtpm2.Params{Config: &cfg, Backend: keys, Logger: s.logger, Transport: conn})
	fresh := errors.Is(err, pkgtpm2.ErrNotInitialized)
	if err != nil && !fresh {
		return &VTPMError{Tenant: st.name, Op: "open", Err: err}
	}
	t, ok := opened.(*pkgtpm2.TPM2)
	if !ok {
		return ErrUnexpectedTPM
	}
	if fresh {
		if err := pkgtpm2.ProvisionFresh(t, t.Config()); err != nil {
			return &VTPMError{Tenant: st.name, Op: "provision", Err: err}
		}
	}
	parent, err := t.PlatformSRKAttributes()
	if err != nil {
		return &VTPMError{Tenant: st.name, Op: "read Platform SRK", Err: err}
	}
	t.SetPolicyBindingResolver(s)
	st.conn = conn
	st.tpm = &ScopeTPM{Scope: st.name, TPM: t, Parent: parent, Keys: keys}
	return nil
}

// StartVTPM starts tenant's vTPM and opens its scope. Starting a running
// vTPM is a no-op.
func (s *Service) StartVTPM(ctx context.Context, tenant string) error {
	st, unlock, err := s.lockScope(tenant)
	if err != nil {
		return err
	}
	defer unlock()
	scope, err := s.requireVTPM(ctx, st)
	if err != nil {
		return err
	}
	if st.tpm != nil {
		return nil
	}
	if err := s.open(ctx, st, scope); err != nil {
		return err
	}
	return s.reconcile(ctx, st, scope)
}

// StopVTPM closes tenant's vTPM connection and stops the vTPM, which saves
// its state. A ScopeTPM obtained before cannot be used afterwards; the next
// use of the scope starts the vTPM again.
func (s *Service) StopVTPM(ctx context.Context, tenant string) error {
	st, unlock, err := s.lockScope(tenant)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := s.requireVTPM(ctx, st); err != nil {
		return err
	}
	if err := s.release(st); err != nil {
		return err
	}
	if err := s.vtpm.Stop(st.name); err != nil {
		return &VTPMError{Tenant: st.name, Op: "stop", Err: err}
	}
	return nil
}

// VTPMStatus reports tenant's vTPM. Without a vTPM supervisor, or for a
// tenant with no running vTPM, Running is false.
func (s *Service) VTPMStatus(tenant string) vtpm.Status {
	name := xscope.TenantName(tenant)
	if s.vtpm == nil {
		return vtpm.Status{Tenant: name}
	}
	return s.vtpm.Status(name)
}

// requireVTPM returns st's scope, or ErrNotVTPMMode when it is not a vtpm
// scope. The caller holds st.mu.
func (s *Service) requireVTPM(ctx context.Context, st *scopeState) (*Scope, error) {
	if s.vtpm == nil {
		return nil, ErrVTPMUnavailable
	}
	scope, err := s.registry.Scope(ctx, st.name)
	if errors.Is(err, ErrScopeNotFound) {
		return nil, ErrNotVTPMMode
	}
	if err != nil {
		return nil, err
	}
	if scope.Mode != ModeVTPM {
		return nil, ErrNotVTPMMode
	}
	return scope, nil
}

// StateKey implements vtpm.StateKeyProvider: tenant's vTPM state key,
// unsealed from the system scope by the physical TPM under the vtpm-state
// policy.
//
// A named instance's key is never cached: every start of the instance
// unseals it again, so a revoked vtpm-state policy or a boot outside it
// refuses the next start.
func (s *Service) StateKey(tenant string) ([]byte, error) {
	cache := !isInstanceID(tenant)
	if key, ok := s.stateKeys.Load(tenant); ok && cache {
		return bytes.Clone(key.([]byte)), nil
	}
	// The system scope is opened (and reconciled) first, so an approval
	// left behind by a crash is renewed before the unseal needs it.
	if _, err := s.EnsureScope(context.Background(), "", nil); err != nil {
		return nil, err
	}
	attrs := s.stateKeyAttrs(tenant, nil)
	if !cache {
		// A named instance's key unseals only while its object is bound
		// to the vtpm-state policy: the stored binding alone decides how
		// UnsealKey authorizes it.
		if _, err := s.verifyInstanceStateKey(context.Background(), tenant, attrs); err != nil {
			return nil, err
		}
	}
	key, err := s.tpm.UnsealKey(attrs, s.keys)
	if err != nil {
		return nil, &SecretsError{Scope: tenant, Op: "unseal vTPM state key", Err: err}
	}
	if !cache {
		return key, nil
	}
	if _, loaded := s.stateKeys.LoadOrStore(tenant, key); loaded {
		// A concurrent call cached the key first: this copy is the caller's.
		return key, nil
	}
	return bytes.Clone(key), nil
}

// stateKeyAttrs returns the attributes of the system-scope sealed object
// holding tenant's vTPM state key, bound to the vtpm-state policy. tenant is
// a tenant ID or a named instance's vtpm.InstanceID.
func (s *Service) stateKeyAttrs(tenant string, key []byte) *types.KeyAttributes {
	cn := stateKeyCNPrefix + tenant
	if name, ok := strings.CutPrefix(tenant, vtpm.InstanceID("")); ok {
		cn = instanceStateKeyCNPrefix + name
	}
	attrs := &types.KeyAttributes{
		CN:            cn,
		KeyType:       types.KeyTypeHMAC,
		Parent:        s.platformSRK,
		StoreType:     types.StoreTPM2,
		TPMPolicy:     VTPMStatePolicy,
		TPMAttributes: &types.TPMAttributes{Hierarchy: tpm2.TPMRHOwner},
	}
	if key != nil {
		attrs.SealData = types.NewSealData(key)
	}
	return attrs
}

// sealStateKey seals key as id's vTPM state key into the object attrs names
// (stateKeyAttrs of id and key) and returns the object's authPolicy. An
// object that exists is not written over. The copy of the key in attrs is
// cleared on every return, and key itself if the seal fails.
func (s *Service) sealStateKey(id string, attrs *types.KeyAttributes, key []byte) (authPolicy []byte, err error) {
	defer attrs.SealData.Clear()
	defer func() {
		if err != nil {
			clear(key)
		}
	}()
	created, err := s.tpm.SealKey(attrs, s.keys, false)
	if err != nil {
		return nil, &SecretsError{Scope: id, Op: "seal vTPM state key", Err: err}
	}
	public, err := created.OutPublic.Contents()
	if err != nil {
		return nil, &SecretsError{Scope: id, Op: "seal vTPM state key", Err: err}
	}
	return public.AuthPolicy.Buffer, nil
}

// ensureStateKey makes sure tenant has a vTPM state key: a random key sealed
// in the system scope under the vtpm-state policy, which is created (over
// the platform PCR) the first time any tenant needs it. A key left by an
// earlier vtpm scope of the tenant is kept, because the vTPM's saved state
// is encrypted with it. ownerAuth authorizes the physical TPM's owner
// hierarchy. The caller holds the tenant's lock, never the system scope's.
func (s *Service) ensureStateKey(ctx context.Context, tenant string, ownerAuth []byte) error {
	st, unlock, err := s.lockScope("")
	if err != nil {
		return err
	}
	defer unlock()
	scope, err := s.loadActive(ctx, st, ownerAuth)
	if err != nil {
		return err
	}
	if err := s.ensureStatePolicy(ctx, st, scope, ownerAuth); err != nil {
		return err
	}

	attrs := s.stateKeyAttrs(tenant, nil)
	_, err = s.keys.Get(attrs, store.FSEXT_PUBLIC_BLOB)
	switch {
	case err == nil:
		return nil
	case !errors.Is(err, store.ErrBlobNotFound):
		return &SecretsError{Scope: tenant, Op: "read vTPM state key", Err: err}
	}

	key, err := randomSecret()
	if err != nil {
		return &SecretsError{Scope: tenant, Op: "generate vTPM state key", Err: err}
	}
	authPolicy, err := s.sealStateKey(tenant, s.stateKeyAttrs(tenant, key), key)
	if err != nil {
		return err
	}
	if err := s.registry.Assign(ctx, st.name, &Assignment{
		ObjectID:   ObjectID(ObjectSealed, attrs.CN),
		Kind:       ObjectSealed,
		Policy:     VTPMStatePolicy,
		AuthPolicy: authPolicy,
		CreatedAt:  s.clock(),
	}); err != nil {
		clear(key)
		return err
	}
	s.stateKeys.Store(tenant, key)
	return nil
}

// EnsureInstanceStateKey makes sure the named vTPM instance has a state key:
// a random AES-256 key sealed in the system scope under the vtpm-state
// policy, which the Manager obtains through StateKey(vtpm.InstanceID(name))
// at every start of the instance. A key the instance already has is kept; a
// key only some of whose sealed blobs exist is never replaced
// (ErrStateKeyIncomplete, or ErrStateKeyUnbound when only the policy binding
// is gone). ownerAuth authorizes the physical TPM's owner hierarchy.
func (s *Service) EnsureInstanceStateKey(ctx context.Context, name string, ownerAuth []byte) error {
	if err := vtpm.ValidateName(name); err != nil {
		return err
	}
	id := vtpm.InstanceID(name)
	st, unlock, err := s.lockScope("")
	if err != nil {
		return err
	}
	defer unlock()
	scope, err := s.loadActive(ctx, st, ownerAuth)
	if err != nil {
		return err
	}
	if err := s.ensureStatePolicy(ctx, st, scope, ownerAuth); err != nil {
		return err
	}

	attrs := s.stateKeyAttrs(id, nil)
	complete, err := s.stateKeyComplete(id, attrs)
	if err != nil {
		return err
	}
	var authPolicy []byte
	if complete {
		// The key may encrypt the instance's saved state: it is kept, and
		// only its assignment is reconciled -- once it is proven to be
		// bound to the vtpm-state policy, since its name was open to any
		// system-scope caller before it was reserved.
		authPolicy, err = s.verifyInstanceStateKey(ctx, id, attrs)
		if err != nil {
			return err
		}
	} else {
		// The instance has no sealed blob at all: a fresh key is sealed,
		// and the seal refuses to write over a blob that appeared since.
		// A key with any blob was kept or refused above.
		key, err := randomSecret()
		if err != nil {
			return &SecretsError{Scope: id, Op: "generate vTPM state key", Err: err}
		}
		// The key is never cached: every start unseals it (StateKey).
		defer clear(key)
		authPolicy, err = s.sealStateKey(id, s.stateKeyAttrs(id, key), key)
		if err != nil {
			return err
		}
	}
	return s.ensureStateKeyAssignment(ctx, st.name, attrs.CN, authPolicy)
}

// isInstanceID reports whether id is a named vTPM instance's ID.
func isInstanceID(id string) bool {
	return strings.HasPrefix(id, vtpm.InstanceID(""))
}

// stateKeyComplete reports whether the sealed state key of id has every part
// an unseal needs: its private and public blobs and its policy binding. It
// reports false only when no part exists. Some but not all parts is an
// error (ErrStateKeyUnbound when only the binding is gone, else
// ErrStateKeyIncomplete), as is a part that cannot be read.
func (s *Service) stateKeyComplete(id string, attrs *types.KeyAttributes) (bool, error) {
	present := make(map[store.FSExtension]bool, 3)
	for _, ext := range []store.FSExtension{store.FSEXT_PRIVATE_BLOB, store.FSEXT_PUBLIC_BLOB, store.FSEXT_TPM_POLICY} {
		_, err := s.keys.Get(attrs, ext)
		switch {
		case err == nil:
			present[ext] = true
		case !errors.Is(err, store.ErrBlobNotFound):
			return false, &SecretsError{Scope: id, Op: "read vTPM state key", Err: err}
		}
	}
	switch {
	case len(present) == 3:
		return true, nil
	case present[store.FSEXT_PRIVATE_BLOB] && present[store.FSEXT_PUBLIC_BLOB]:
		// The sealed key itself survives; only its policy binding is gone.
		// State may be encrypted under it, so it is never replaced.
		return false, &SecretsError{Scope: id, Op: "read vTPM state key", Err: ErrStateKeyUnbound}
	case len(present) > 0:
		// Part of the key survives; what is missing may have been lost,
		// not never written, and state may be encrypted under the key.
		return false, &SecretsError{Scope: id, Op: "read vTPM state key", Err: ErrStateKeyIncomplete}
	default:
		return false, nil
	}
}

// verifyInstanceStateKey returns the authPolicy of the named instance id's
// sealed state key once it has proven the key is bound to the system scope's
// vtpm-state policy: its policy binding names that policy and its NV index,
// with no password branch, and its public area carries exactly the
// authPolicy of that index with USERWITHAUTH clear. Anything else is
// ErrStateKeyPolicyMismatch: the object may have been sealed under another
// policy by a caller who used the name before it was reserved.
func (s *Service) verifyInstanceStateKey(ctx context.Context, id string, attrs *types.KeyAttributes) ([]byte, error) {
	mismatch := func(detail string) error {
		return &SecretsError{Scope: id, Op: "verify vTPM state key", Err: fmt.Errorf("%w: %s", ErrStateKeyPolicyMismatch, detail)}
	}
	system, err := scopeName("")
	if err != nil {
		return nil, err
	}
	p, err := s.registry.Policy(ctx, system, VTPMStatePolicy)
	if err != nil {
		return nil, &SecretsError{Scope: id, Op: "verify vTPM state key", Err: err}
	}
	record, err := s.keys.Get(attrs, store.FSEXT_TPM_POLICY)
	if err != nil {
		return nil, &SecretsError{Scope: id, Op: "read vTPM state key", Err: err}
	}
	binding, err := store.UnmarshalTPMPolicyBinding(record)
	if err != nil {
		return nil, &SecretsError{Scope: id, Op: "read vTPM state key", Err: err}
	}
	switch {
	case binding.Policy != VTPMStatePolicy:
		return nil, mismatch("binding names policy " + strconv.Quote(binding.Policy))
	case binding.Index != p.Index:
		return nil, mismatch(fmt.Sprintf("binding names NV index 0x%08x, not 0x%08x", binding.Index, p.Index))
	case binding.AuthValueBranch:
		return nil, mismatch("binding has a password branch")
	}
	blob, err := s.keys.Get(attrs, store.FSEXT_PUBLIC_BLOB)
	if err != nil {
		return nil, &SecretsError{Scope: id, Op: "read vTPM state key", Err: err}
	}
	public, err := tpm2.Unmarshal[tpm2.TPMTPublic](blob)
	if err != nil {
		return nil, &SecretsError{Scope: id, Op: "read vTPM state key", Err: err}
	}
	if public.ObjectAttributes.UserWithAuth {
		return nil, mismatch("the object is usable with its auth value")
	}
	want, _, err := pkgtpm2.AuthorizedObjectPolicy(policyHashAlg, tpm2.TPM2BName{Buffer: p.IndexName}, false)
	if err != nil {
		return nil, &SecretsError{Scope: id, Op: "verify vTPM state key", Err: err}
	}
	if !bytes.Equal(public.AuthPolicy.Buffer, want) {
		return nil, mismatch("its authPolicy is another policy's")
	}
	return public.AuthPolicy.Buffer, nil
}

// ensureStateKeyAssignment records that the sealed object cn follows the
// vtpm-state policy, unless the system scope already records it.
func (s *Service) ensureStateKeyAssignment(ctx context.Context, system, cn string, authPolicy []byte) error {
	objectID := ObjectID(ObjectSealed, cn)
	assigned, err := s.registry.Assignments(ctx, system)
	if err != nil {
		return err
	}
	for _, a := range assigned {
		if a.ObjectID == objectID && a.Policy == VTPMStatePolicy && bytes.Equal(a.AuthPolicy, authPolicy) {
			return nil
		}
	}
	return s.registry.Assign(ctx, system, &Assignment{
		ObjectID:   objectID,
		Kind:       ObjectSealed,
		Policy:     VTPMStatePolicy,
		AuthPolicy: authPolicy,
		CreatedAt:  s.clock(),
	})
}

// ensureStatePolicy creates the system scope's vtpm-state policy over the
// physical TPM's platform PCR set when it does not exist. The caller holds the
// system scope's lock.
func (s *Service) ensureStatePolicy(ctx context.Context, st *scopeState, scope *Scope, ownerAuth []byte) error {
	_, err := s.registry.Policy(ctx, st.name, VTPMStatePolicy)
	if !errors.Is(err, ErrPolicyNotFound) {
		return err
	}
	cfg := s.tpm.Config()
	bank := cfg.PlatformPCRBank
	if bank == "" {
		bank = pkgtpm2.PCRBankSHA256
	}
	branches, err := validateBranches([]Branch{PCRBranch(bank, cfg.PlatformPCRs...)})
	if err != nil {
		return err
	}
	_, err = s.createPolicy(ctx, st, scope, CreatePolicyRequest{
		Name:        VTPMStatePolicy,
		Description: "Seals each vTPM's state key to the physical TPM's platform PCR.",
		Branches:    branches,
		OwnerAuth:   ownerAuth,
	})
	return err
}
