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

package xkms

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/continuous"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// SetAttestationVerdictStore wires the store of re-attestation verdicts the
// verdict verbs read. A service without one answers ErrNotConfigured.
func (s *XKMSService) SetAttestationVerdictStore(store *continuous.Store) { s.verdicts.store(store) }

// AttestationVerdictStore returns the wired verdict store, or nil when none
// is wired.
func (s *XKMSService) AttestationVerdictStore() *continuous.Store { return s.verdicts.load() }

// ListAttestationVerdicts returns one page of a device's verdicts, newest
// first: the reverse of the order they were saved in, not of their appraisal
// times. A slow writer that saves an appraisal of 10:00 after one of 10:05
// puts the 10:00 verdict first, while the store's LatestVerdict returns the
// one of 10:05. The device is one of the caller's tenant (callerTenant): a device of
// another tenant reads as a device with no verdicts, so the caller learns
// nothing of it.
//
// Permission: attestation_verdicts:list, checked here so that the embedded
// path enforces it too.
func (s *XKMSService) ListAttestationVerdicts(ctx context.Context, req *continuous.ListVerdictsRequest) (*continuous.ListVerdictsResponse, error) {
	store := s.verdicts.load()
	if store == nil {
		return nil, ErrNotConfigured
	}
	if err := s.AuthorizeCaller(ctx, auth.ResourceAttestationVerdicts, auth.ActionList); err != nil {
		return nil, err
	}
	return store.ListVerdictsNewestFirst(ctx, callerTenant(ctx), req)
}
