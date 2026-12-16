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

	"github.com/google/go-tpm/tpm2/transport"
	xscope "github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/vtpm"
)

// instanceStateKeyCNPrefix names the sealed object, in the system scope,
// that holds a named vTPM instance's state key.
const instanceStateKeyCNPrefix = "vtpm-instance-state-"

// StartInstance starts the named vTPM instance (see vtpm.Manager
// StartInstance). Its random AES-256 state key is created on the first
// start and sealed in the system scope under the vtpm-state policy;
// ownerAuth authorizes the physical TPM's owner hierarchy for that. Every
// start unseals the key only after the host's boot is shown to be within the
// vtpm-state policy, or fails with *HostBootError.
func (s *Service) StartInstance(ctx context.Context, spec vtpm.InstanceSpec, ownerAuth []byte) error {
	if s.vtpm == nil {
		return ErrVTPMUnavailable
	}
	if err := vtpm.ValidateInstanceName(spec.Name); err != nil {
		return err
	}
	if _, err := s.ensureSealedStateKey(ctx, "instance "+spec.Name, instanceStateKeyCNPrefix+spec.Name, ownerAuth); err != nil {
		return err
	}
	if err := s.vtpm.StartInstance(ctx, spec); err != nil {
		return &InstanceError{Instance: spec.Name, Op: "start", Err: err}
	}
	return nil
}

// StopInstance stops the named vTPM instance, which records its generation
// and state digest.
func (s *Service) StopInstance(name string) error {
	if s.vtpm == nil {
		return ErrVTPMUnavailable
	}
	if err := s.vtpm.StopInstance(name); err != nil {
		return &InstanceError{Instance: name, Op: "stop", Err: err}
	}
	return nil
}

// InstanceStatus reports the named vTPM instance. Without a vTPM
// supervisor, Running is false.
func (s *Service) InstanceStatus(name string) vtpm.InstanceStatus {
	if s.vtpm == nil {
		return vtpm.InstanceStatus{Name: name}
	}
	return s.vtpm.InstanceStatus(name)
}

// InstanceTransport returns a connection to a server-mode instance's
// command socket (see vtpm.Manager InstanceTransport). The caller closes
// it.
func (s *Service) InstanceTransport(name string) (transport.TPMCloser, error) {
	if s.vtpm == nil {
		return nil, ErrVTPMUnavailable
	}
	conn, err := s.vtpm.InstanceTransport(name)
	if err != nil {
		return nil, &InstanceError{Instance: name, Op: "connect", Err: err}
	}
	return conn, nil
}

// InstanceStateKey implements vtpm.InstanceKeyProvider: the named
// instance's state key, unsealed from the system scope by the physical TPM
// under the vtpm-state policy. It is never cached: every start (and restart)
// checks the host's boot first and refuses one outside the policy with
// *HostBootError.
func (s *Service) InstanceStateKey(name string) ([]byte, error) {
	if err := vtpm.ValidateInstanceName(name); err != nil {
		return nil, err
	}
	ctx := context.Background()
	if _, err := s.EnsureScope(ctx, "", nil); err != nil {
		return nil, err
	}
	if err := s.checkHostBoot(ctx, name); err != nil {
		return nil, err
	}
	key, err := s.tpm.UnsealKey(s.sealedStateKeyAttrs(instanceStateKeyCNPrefix+name, nil), s.keys)
	if err != nil {
		return nil, &SecretsError{Scope: "instance " + name, Op: "unseal vTPM instance state key", Err: err}
	}
	return key, nil
}

// checkHostBoot refuses, with *HostBootError, a host whose current PCR
// values satisfy no branch of the vtpm-state policy: in every branch some
// pcr condition's recorded digest differs from the digest of the physical
// TPM's PCRs now. A branch without pcr conditions does not judge the boot
// and so allows it. A missing policy or an unreadable PCR is an error.
func (s *Service) checkHostBoot(ctx context.Context, instance string) error {
	policy, err := s.registry.Policy(ctx, xscope.SystemTenant, VTPMStatePolicy)
	if err != nil {
		return &InstanceError{Instance: instance, Op: "read the vtpm-state policy", Err: err}
	}
	for _, branch := range policy.Branches {
		holds, err := s.pcrConditionsHold(branch)
		if err != nil {
			return &InstanceError{Instance: instance, Op: "read the host's PCRs", Err: err}
		}
		if holds {
			return nil
		}
	}
	return &HostBootError{Instance: instance, Policy: VTPMStatePolicy}
}

// pcrConditionsHold reports whether every pcr condition of branch holds for
// the physical TPM's current PCR values.
func (s *Service) pcrConditionsHold(branch Branch) (bool, error) {
	for _, c := range branch.Conditions {
		if c.Type != ConditionPCR {
			continue
		}
		if len(c.PCRDigest) == 0 {
			return false, nil
		}
		values, err := readPCRs(s.tpm, xscope.SystemTenant, c.Bank, c.PCRs)
		if err != nil {
			return false, err
		}
		if !bytes.Equal(pcrDigest(c.PCRs, values), c.PCRDigest) {
			return false, nil
		}
	}
	return true, nil
}
