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

// Package format is the one registry of attestation evidence formats.
//
// An entry names a format, the platform class its evidence belongs to, the
// purposes of the trust roots that anchor it, the names of its registers and
// the verifier that checks it. device-attest-01, endorse-01 and key release
// all read the same registry, so a new hardware platform is a new entry and
// no change to any protocol. A format with no entry is refused by its name.
//
// The server registers its formats when it starts (pkg/compose). There is no
// build tag and no init: the registry decides which formats a server takes.
package format

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// Name names an evidence format, for example "tpm" or "dice".
type Name string

var (
	// ErrUnknownFormat is returned for a format the registry has no entry
	// for. It is always wrapped in an *UnknownFormatError naming the format.
	ErrUnknownFormat = errors.New("attestation format is not registered")

	// ErrFormatConflict is returned when a format is registered under a
	// second class.
	ErrFormatConflict = errors.New("attestation format already registered")

	// ErrInvalidEntry is returned for an entry without a name or a class.
	ErrInvalidEntry = errors.New("attestation format entry must name its format and platform class")
)

// UnknownFormatError is a format the registry has no entry for.
type UnknownFormatError struct {
	Name Name
}

func (e *UnknownFormatError) Error() string {
	return fmt.Sprintf("attestation format %q is not registered", e.Name.Bounded())
}

// MaxDiagnosticName bounds the bytes of a format name a diagnostic repeats.
// The name comes from the client, so every rendering of it (the problem
// document, the log, the audit record) is bounded the same way.
const MaxDiagnosticName = 64

// Bounded returns n cut to MaxDiagnosticName bytes, marked with "..." when
// it was cut. The cut never splits a UTF-8 sequence.
func (n Name) Bounded() string {
	s := string(n)
	if len(s) <= MaxDiagnosticName {
		return s
	}
	cut := MaxDiagnosticName
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// Is reports ErrUnknownFormat.
func (e *UnknownFormatError) Is(target error) bool { return target == ErrUnknownFormat }

// ErrNoVerifier is returned for a registered format whose entry has no
// verifier: it contributes its class and is appraised elsewhere. It is always
// wrapped in a *NoVerifierError naming the format.
var ErrNoVerifier = errors.New("attestation format has no verifier")

// NoVerifierError is a registered format a caller cannot verify because its
// entry has no verifier.
type NoVerifierError struct {
	Name Name
}

func (e *NoVerifierError) Error() string {
	return fmt.Sprintf("attestation format %q has no verifier", e.Name.Bounded())
}

// Is reports ErrNoVerifier.
func (e *NoVerifierError) Is(target error) bool { return target == ErrNoVerifier }

// UnsupportedName returns the format err refuses by its name: the format of
// an *UnknownFormatError or a *NoVerifierError in err's chain.
func UnsupportedName(err error) (Name, bool) {
	var unknown *UnknownFormatError
	if errors.As(err, &unknown) {
		return unknown.Name, true
	}
	var unverified *NoVerifierError
	if errors.As(err, &unverified) {
		return unverified.Name, true
	}
	return "", false
}

// Evidence is what a verifier checks.
type Evidence struct {
	// Payload is the evidence as the device sent it.
	Payload []byte

	// Nonce is the value the server chose for this evidence; the evidence
	// must have been made for it.
	Nonce []byte

	// Anchors carries the format's trust inputs (its roots, the device
	// registry), taken from the server's stores and never from the request.
	// Its type is the format's own.
	Anchors any
}

// Result is evidence a verifier accepted.
type Result struct {
	// Format is the format of the evidence.
	Format Name

	// Device names the hardware identity the evidence came from, so the
	// evidence of one device never passes for another's.
	Device string

	// Detail is the format's own result.
	Detail any
}

// Verifier checks evidence of one format.
type Verifier interface {
	Verify(ctx context.Context, ev Evidence) (*Result, error)
}

// VerifierFunc adapts a function to a Verifier.
type VerifierFunc func(ctx context.Context, ev Evidence) (*Result, error)

// Verify calls f.
func (f VerifierFunc) Verify(ctx context.Context, ev Evidence) (*Result, error) { return f(ctx, ev) }

// Entry is one evidence format.
type Entry struct {
	// Name names the format.
	Name Name

	// Class is the platform class a release condition names, for example
	// "tpm", "dice" or "trustzone". It never names a board or a product.
	Class string

	// RootPurposes are the purposes of the trust roots in the root store
	// that anchor this format's evidence, for example "ak-root".
	RootPurposes []string

	// Registers names the measurement registers the evidence carries.
	Registers []string

	// Verifier checks the evidence. A format appraised elsewhere, which only
	// contributes its class, has none.
	Verifier Verifier
}

// Registry maps format names to their entries. It is safe for concurrent
// use.
type Registry struct {
	mu      sync.RWMutex
	entries map[Name]Entry
}

// NewRegistry returns a registry holding entries.
func NewRegistry(entries ...Entry) (*Registry, error) {
	r := &Registry{entries: make(map[Name]Entry, len(entries))}
	for _, e := range entries {
		if err := r.Register(e); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Register adds e. Registering a format again under the same class keeps
// the first entry; a second class for it returns ErrFormatConflict, and an
// entry without a name or class ErrInvalidEntry.
func (r *Registry) Register(e Entry) error {
	if strings.TrimSpace(string(e.Name)) == "" || strings.TrimSpace(e.Class) == "" {
		return ErrInvalidEntry
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if have, ok := r.entries[e.Name]; ok {
		if have.Class == e.Class {
			return nil
		}
		return fmt.Errorf("%w: %q is registered as %q", ErrFormatConflict, string(e.Name), have.Class)
	}
	e.RootPurposes = slices.Clone(e.RootPurposes)
	e.Registers = slices.Clone(e.Registers)
	r.entries[e.Name] = e.clone()
	return nil
}

// Lookup returns the entry for name, or an *UnknownFormatError naming it.
func (r *Registry) Lookup(name Name) (Entry, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[name]
	if !ok {
		return Entry{}, &UnknownFormatError{Name: name}
	}
	return e.clone(), nil
}

// clone returns e with its slices copied, so a caller that changes what it
// was given does not change the registry.
func (e Entry) clone() Entry {
	e.RootPurposes = slices.Clone(e.RootPurposes)
	e.Registers = slices.Clone(e.Registers)
	return e
}

// Class returns the platform class name is registered under.
func (r *Registry) Class(name Name) (string, bool) {
	e, err := r.Lookup(name)
	if err != nil {
		return "", false
	}
	return e.Class, true
}

// Names returns the registered formats, sorted.
func (r *Registry) Names() []Name {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]Name, 0, len(r.entries))
	for name := range r.entries {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Entries returns the registered entries, sorted by name.
func (r *Registry) Entries() []Entry {
	names := r.Names()
	r.mu.RLock()
	defer r.mu.RUnlock()
	entries := make([]Entry, 0, len(names))
	for _, name := range names {
		if e, ok := r.entries[name]; ok {
			entries = append(entries, e.clone())
		}
	}
	return entries
}

// RootPurposes returns the trust-root purposes the entries name, sorted and
// without duplicates.
func (r *Registry) RootPurposes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var purposes []string
	for _, e := range r.entries {
		purposes = append(purposes, e.RootPurposes...)
	}
	slices.Sort(purposes)
	return slices.Compact(purposes)
}
