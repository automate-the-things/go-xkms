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

	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format/formattest"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every format the server registers at start-up with a verifier runs the
// conformance test, over the registry the server builds (compose), not a
// list of this package's own: a format added there without a fixture here
// fails.
func TestStartupFormats_RunConformance(t *testing.T) {
	reg, err := compose.BuildAttestationFormats()
	require.NoError(t, err)
	for _, entry := range reg.Entries() {
		if entry.Verifier == nil {
			continue
		}
		t.Run(string(entry.Name), func(t *testing.T) {
			fixture, ok := deviceattest01.ConformanceFixtures[entry.Name]
			require.True(t, ok, "format %q has no conformance fixture", entry.Name)
			formattest.Run(t, entry, fixture(t))
		})
	}
	formattest.RequireEvery(t, reg)
}

// A registered format with no verifier and no named test that appraises it
// elsewhere fails the conformance test by name; it is never skipped.
func TestStartupFormats_AFormatWithoutAVerifierIsNamed(t *testing.T) {
	reg, err := format.NewRegistry(
		format.Entry{Name: "new-format", Class: "trustzone"},
		format.Entry{Name: format.Name(attestation.FormatAndroidKey), Class: "trustzone"},
	)
	require.NoError(t, err)
	assert.Equal(t, []format.Name{"new-format"}, unconformed(reg))
}
