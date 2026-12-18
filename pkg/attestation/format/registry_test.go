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

package format

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func nopVerifier() Verifier {
	return VerifierFunc(func(context.Context, Evidence) (*Result, error) { return &Result{}, nil })
}

func entry(name Name, class string) Entry {
	return Entry{Name: name, Class: class, Verifier: nopVerifier()}
}

// A format this build does not carry is refused by its name, so an operator
// reads which format is missing, not only that one is.
func TestRegistry_UnknownFormatIsNamed(t *testing.T) {
	reg, err := NewRegistry(entry("tpm", "tpm"))
	require.NoError(t, err)

	_, err = reg.Lookup("edgelock")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnknownFormat)
	var unknown *UnknownFormatError
	require.True(t, errors.As(err, &unknown))
	assert.Equal(t, Name("edgelock"), unknown.Name)
	assert.Contains(t, err.Error(), `"edgelock"`)

	_, ok := reg.Class("edgelock")
	assert.False(t, ok)

	got, err := reg.Lookup("tpm")
	require.NoError(t, err)
	assert.Equal(t, "tpm", got.Class)
}


// A client-sent format name is bounded in the error itself, so the log line
// and the audit record that repeat err.Error() are bounded as the problem
// document is (#3425).
func TestUnknownFormatError_BoundsTheName(t *testing.T) {
	long := Name(strings.Repeat("x", 1<<16))
	msg := (&UnknownFormatError{Name: long}).Error()
	assert.Less(t, len(msg), MaxDiagnosticName+64)
	assert.Contains(t, msg, strings.Repeat("x", MaxDiagnosticName)+"...")

	// A multi-byte name is never cut inside a UTF-8 sequence.
	wide := Name(strings.Repeat("é", MaxDiagnosticName))
	assert.True(t, utf8.ValidString(wide.Bounded()))
	assert.Equal(t, "tpm", Name("tpm").Bounded())
}

// A format belongs to one platform class: a second class for it is refused,
// the same entry again is not, and a blank name or class is refused.
func TestRegistry_RefusesSecondClassForAFormat(t *testing.T) {
	reg, err := NewRegistry()
	require.NoError(t, err)
	require.NoError(t, reg.Register(entry("test/sev-snp-report", "confidential-vm")))
	require.NoError(t, reg.Register(entry("test/sev-snp-report", "confidential-vm")))

	err = reg.Register(entry("test/sev-snp-report", "tpm"))
	assert.ErrorIs(t, err, ErrFormatConflict)
	assert.Contains(t, err.Error(), `"test/sev-snp-report"`)
	class, ok := reg.Class("test/sev-snp-report")
	assert.True(t, ok)
	assert.Equal(t, "confidential-vm", class)

	assert.ErrorIs(t, reg.Register(entry("", "tpm")), ErrInvalidEntry)
	assert.ErrorIs(t, reg.Register(entry("x", " ")), ErrInvalidEntry)

	_, err = NewRegistry(entry("a", "tpm"), entry("a", "dice"))
	assert.ErrorIs(t, err, ErrFormatConflict)
}

// The registry lists its formats and the trust-root purposes their entries
// name, in a stable order, without duplicates.
func TestRegistry_NamesAndRootPurposes(t *testing.T) {
	a := entry("b-format", "tpm")
	a.RootPurposes = []string{"ak-root", "ek-root"}
	b := entry("a-format", "tpm")
	b.RootPurposes = []string{"ak-root"}
	reg, err := NewRegistry(a, b)
	require.NoError(t, err)
	assert.Equal(t, []Name{"a-format", "b-format"}, reg.Names())
	assert.Equal(t, []string{"ak-root", "ek-root"}, reg.RootPurposes())
	assert.Len(t, reg.Entries(), 2)
}

// What Lookup and Entries return is a copy: editing its trust-root purposes
// or registers leaves the registered entry as it was.
func TestRegistry_LookupsReturnCopies(t *testing.T) {
	e := entry("tpm", "tpm")
	e.RootPurposes = []string{"ak-root"}
	e.Registers = []string{"pcr0"}
	reg, err := NewRegistry(e)
	require.NoError(t, err)

	got, err := reg.Lookup("tpm")
	require.NoError(t, err)
	got.RootPurposes[0] = "android-root"
	got.Registers[0] = "pcr9"

	listed := reg.Entries()
	require.Len(t, listed, 1)
	listed[0].RootPurposes[0] = "ek-root"
	listed[0].Registers[0] = "pcr7"

	again, err := reg.Lookup("tpm")
	require.NoError(t, err)
	assert.Equal(t, []string{"ak-root"}, again.RootPurposes)
	assert.Equal(t, []string{"pcr0"}, again.Registers)
	assert.Equal(t, []string{"ak-root"}, reg.RootPurposes())
}
