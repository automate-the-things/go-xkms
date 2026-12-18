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

// unconformed returns the formats in reg that have no verifier for the
// conformance test to run.
func unconformed(reg *format.Registry) []format.Name {
	var names []format.Name
	for _, entry := range reg.Entries() {
		if entry.Verifier == nil {
			names = append(names, entry.Name)
		}
	}
	return names
}

// conformanceFixture returns the conformance fixture of the start-up format
// name: this package's own, or startupFixtures'.
func conformanceFixture(name format.Name) (func(*testing.T) formattest.Fixture, bool) {
	if fixture, ok := deviceattest01.ConformanceFixtures[name]; ok {
		return fixture, true
	}
	fixture, ok := startupFixtures[name]
	return fixture, ok
}

// Every format the server registers at start-up with a verifier runs the
// conformance test, over the registry the server builds (compose), not a
// list of this package's own: a format added there without a fixture here
// fails, and so does a format without a verifier.
func TestStartupFormats_RunConformance(t *testing.T) {
	reg, err := compose.BuildAttestationFormats()
	require.NoError(t, err)
	for _, name := range unconformed(reg) {
		t.Errorf("format %q has no verifier", name)
	}
	for _, entry := range reg.Entries() {
		if entry.Verifier == nil {
			continue
		}
		t.Run(string(entry.Name), func(t *testing.T) {
			fixture, ok := conformanceFixture(entry.Name)
			require.True(t, ok, "format %q has no conformance fixture", entry.Name)
			formattest.Run(t, entry, fixture(t))
		})
	}
	formattest.RequireEvery(t, reg)
}

// A registered format with no verifier fails the conformance test by name;
// it is never skipped.
func TestStartupFormats_AFormatWithoutAVerifierIsNamed(t *testing.T) {
	reg, err := format.NewRegistry(
		format.Entry{Name: "new-format", Class: "trustzone"},
		format.Entry{Name: format.Name(attestation.FormatAndroidKey), Class: "trustzone"},
	)
	require.NoError(t, err)
	assert.Equal(t, []format.Name{format.Name(attestation.FormatAndroidKey), "new-format"}, unconformed(reg))
}
