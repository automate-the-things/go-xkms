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
	"testing"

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
	assert.ErrorIs(t, reg.Register(Entry{Name: "no-verifier", Class: "tpm"}), ErrInvalidEntry, "a format without an implementation")
	_, ok = reg.Class("no-verifier")
	assert.False(t, ok)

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

// A caller editing an entry it read changes neither the registry nor what
// the next caller reads.
func TestRegistry_ReturnedEntriesAreCopies(t *testing.T) {
	e := entry("tpm", "tpm")
	e.RootPurposes = []string{"ak-root"}
	e.Registers = []string{"pcr0"}
	reg, err := NewRegistry(e)
	require.NoError(t, err)
	e.RootPurposes[0], e.Registers[0] = "edited", "edited"

	got, err := reg.Lookup("tpm")
	require.NoError(t, err)
	got.RootPurposes[0], got.Registers[0] = "edited", "edited"
	listed := reg.Entries()
	listed[0].RootPurposes[0], listed[0].Registers[0] = "edited", "edited"

	again, err := reg.Lookup("tpm")
	require.NoError(t, err)
	assert.Equal(t, []string{"ak-root"}, again.RootPurposes)
	assert.Equal(t, []string{"pcr0"}, again.Registers)
	assert.Equal(t, []string{"ak-root"}, reg.RootPurposes())
}
