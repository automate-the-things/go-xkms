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

	// ErrInvalidEntry is returned for an entry without a name, a class or a
	// verifier: a format the build has no implementation of is not registered,
	// so every protocol refuses it.
	ErrInvalidEntry = errors.New("attestation format entry must name its format and platform class and carry its verifier")
)

// UnknownFormatError is a format the registry has no entry for.
type UnknownFormatError struct {
	Name Name
}

func (e *UnknownFormatError) Error() string {
	return fmt.Sprintf("attestation format %q is not registered", string(e.Name))
}

// Is reports ErrUnknownFormat.
func (e *UnknownFormatError) Is(target error) bool { return target == ErrUnknownFormat }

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

	// ReleaseTarget says the class's evidence may release a key
	// (attested-key-release). A class that only enrols and is appraised, as
	// trustzone, leaves it false, and key release refuses it whatever a
	// release condition lists.
	ReleaseTarget bool

	// Verifier checks the evidence. It is required: the registry holds only
	// formats the build has an implementation of.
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
// entry without a name, class or verifier ErrInvalidEntry.
func (r *Registry) Register(e Entry) error {
	if strings.TrimSpace(string(e.Name)) == "" || strings.TrimSpace(e.Class) == "" || e.Verifier == nil {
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

// clone returns e with its own copies of the slices, so a caller editing a
// returned entry never changes the registry's.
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
