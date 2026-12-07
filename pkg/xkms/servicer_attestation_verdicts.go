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

import "github.com/jeremyhahn/go-xkms/pkg/attestation/continuous"

// continuousAttestation pairs the re-attestation engine with the store its
// verdicts are read from.
type continuousAttestation struct {
	engine *continuous.Engine
	store  *continuous.Store
}

// SetContinuousAttestation wires the verdict verbs. A nil store leaves them
// unconfigured; a store without an engine serves the stored verdicts but
// cannot re-attest.
func (s *XKMSService) SetContinuousAttestation(engine *continuous.Engine, store *continuous.Store) {
	if store == nil {
		s.verdicts.store(nil)
		return
	}
	s.verdicts.store(&continuousAttestation{engine: engine, store: store})
}

// SetDefaultContinuousAttestation serves the verdicts of store, without an
// engine, only when no subsystem is wired yet; it reports whether it did. A
// pair a host configured with SetContinuousAttestation is never replaced, so
// its engine keeps answering ReattestDevice. The check and the store are one
// atomic step.
func (s *XKMSService) SetDefaultContinuousAttestation(store *continuous.Store) bool {
	if store == nil {
		return false
	}
	next := &continuousAttestation{store: store}
	for {
		cur := s.verdicts.ref.Load()
		if cur != nil && *cur != nil {
			return false
		}
		if s.verdicts.ref.CompareAndSwap(cur, &next) {
			return true
		}
	}
}
