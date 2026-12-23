//go:build tpm_simulator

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

package deviceattest01_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format/formattest"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
)

// Every format the server registers (pkg/compose) runs the conformance test,
// whichever package it comes from: the entries are the composed ones, not
// this package's, so a format added to the compose list without a fixture
// that passes conformance fails here (#3265).
func TestFormats_RunConformance(t *testing.T) {
	reg, err := compose.BuildAttestationFormats()
	require.NoError(t, err)
	for _, entry := range reg.Entries() {
		t.Run(string(entry.Name), func(t *testing.T) {
			fixture, ok := deviceattest01.ConformanceFixtures[entry.Name]
			require.True(t, ok, "composed format %q has no conformance fixture", entry.Name)
			formattest.Run(t, entry, fixture(t))
		})
	}
	formattest.RequireEvery(t, reg)
}
