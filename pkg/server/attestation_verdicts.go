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

package server

import (
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
)

// initializeAttestationVerdictStore builds the store of re-attestation
// verdicts (compose.BuildAttestationVerdictStore, the path an embedding host's
// module takes) over the appraisal.DatabaseName database, where the
// re-attestation engine keeps them.
func (s *Server) initializeAttestationVerdictStore() error {
	daos, err := s.daoFactory(appraisal.DatabaseName)
	if err != nil {
		return err
	}
	store, err := compose.BuildAttestationVerdictStore(daos)
	if err != nil {
		return &ErrStorageCreate{Resource: "attestation verdict storage", Err: err}
	}
	s.attestationVerdicts = store
	s.logger.Info("xkms feature on", "feature", compose.FeatureAttestationVerdicts)
	return nil
}
