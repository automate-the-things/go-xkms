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

// Package format is the one registry of evidence and log formats (SPEC row
// hardware-root-endorsement, docs/hardware-root-endorsement/). An entry names
// a format, the platform class its evidence belongs to, the purposes of its
// trust roots, the registers it reports, the manifest claims it can produce
// with the class of each, what its measurement log shows, and its verifier.
//
// The registry, not a build tag, decides what a build accepts: the server
// registers its formats when it starts (pkg/compose), and a format that is
// not registered is refused with a *Error naming it. A new hardware platform
// is a new entry, with no protocol or core change.
package format

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// Name names an evidence or measurement log format, for example "tpm".
type Name string

// Log declares what a measurement log in a format shows. A format that
// declares nothing is read as a log that neither starts at boot nor records
// policy exceptions.
type Log struct {
	// StartsAtBoot is true when a replayed log of the format holds every
	// extend since its registers were last cleared at boot.
	StartsAtBoot bool
	// RecordsExceptions is true when the log records every policy
	// exception, so a replayed log from boot that holds none shows the
	// platform had none (docs/attested-key-release/engineering.md §7 step 9).
	RecordsExceptions bool
}

// Evidence is what a format's verifier appraises.
type Evidence struct {
	// Format is the format the evidence claims to be in.
	Format Name
	// Nonce is the nonce the verifier chose; the evidence must be made
	// over it.
	Nonce []byte
	// Body is the format's evidence, in the form its protocol carries it.
	Body any
}

// Result is what a format's verifier established.
type Result struct {
	// Claims names each manifest claim the evidence produced and its class.
	// Every one must be declared by the format's entry under that class.
	Claims map[string]claims.Class
	// Detail is the protocol's own record of the verified evidence.
	Detail any
}

// Verifier appraises evidence of one format.
type Verifier interface {
	Verify(ctx context.Context, ev Evidence) (*Result, error)
}

// VerifierFunc adapts a function to a Verifier.
type VerifierFunc func(ctx context.Context, ev Evidence) (*Result, error)

// Verify calls f.
func (f VerifierFunc) Verify(ctx context.Context, ev Evidence) (*Result, error) { return f(ctx, ev) }

// Entry is one registered format.
type Entry struct {
	// Name is the format's name. Required.
	Name Name
	// Class is the platform class its evidence belongs to, for example
	// "tpm" or "trustzone"; never a board or a vendor product. Required.
	Class string
	// RootPurposes are the purposes, in the root store, of the trust roots
	// its evidence chains to (the endorsement kinds, such as "ak-root").
	RootPurposes []string
	// Registers names the registers its evidence reports, if any.
	Registers []string
	// Claims declares every manifest claim the format can produce and the
	// class of each. Required: an entry without it is refused.
	Claims map[string]claims.Class
	// Log declares what a measurement log in this format shows.
	Log Log
	// Verifier appraises the format's evidence. An entry registered
	// without one is known by name and class, and Verify refuses its
	// evidence with ErrNoVerifier. Register refuses an entry whose
	// Verifier holds a nil function or a nil pointer.
	Verifier Verifier
	// ReleaseTarget declares that a protected key may be released to a
	// workload that proves itself with this format's evidence
	// (pkg/keyrelease). It is false unless the entry says so: a format
	// whose devices only enrol or are appraised is never a target. An
	// entry that sets it needs a Verifier. It does not make a target of the
	// class "trustzone", whose devices only enrol and are appraised:
	// pkg/keyrelease refuses that class whatever its entry sets.
	ReleaseTarget bool
}

// The registry's refusals. Each is returned inside an *Error that names the
// format.
var (
	// ErrUnknownFormat: the format is not registered in this build.
	ErrUnknownFormat = errors.New("format: not registered")
	// ErrInvalidEntry: the entry lacks its name or class, or declares a
	// claim the manifest claims registry does not know or allow under the
	// declared class, or holds a nil function or pointer as its verifier,
	// or is a release target without a verifier.
	ErrInvalidEntry = errors.New("format: invalid entry")
	// ErrNoClaimDeclarations: the entry declares no manifest claims.
	ErrNoClaimDeclarations = errors.New("format: entry declares no manifest claims")
	// ErrClassConflict: the format is already registered under another
	// platform class.
	ErrClassConflict = errors.New("format: registered under another class")
	// ErrDuplicateFormat: the format is already registered.
	ErrDuplicateFormat = errors.New("format: already registered")
	// ErrNoVerifier: the format is registered without a verifier.
	ErrNoVerifier = errors.New("format: no verifier registered")
	// ErrUndeclaredClaim: a verifier result carries a claim its entry does
	// not declare, or under another class.
	ErrUndeclaredClaim = errors.New("format: undeclared claim")
	// ErrNoResult: a verifier returned neither a result nor an error.
	ErrNoResult = errors.New("format: verifier returned no result")
)

// Error is a refusal that names the format it concerns.
type Error struct {
	Format Name
	Err    error
	// Detail says what was refused, when Err alone does not.
	Detail string
}

// Error implements error.
func (e *Error) Error() string {
	msg := fmt.Sprintf("%v: %q", e.Err, e.Format)
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// Unwrap returns the sentinel.
func (e *Error) Unwrap() error { return e.Err }

// referenceSignerPurpose is the endorsement kind of the key or CA that signs
// reference values (appraisal.EndorsementReferenceSigner). A root purpose
// anchors evidence with a CA certificate only, so a format that declared this
// one would make the pinned reference signer key unstorable.
const referenceSignerPurpose = "reference-signer"

// Registry holds the registered formats. It is safe for concurrent use.
type Registry struct {
	mu      sync.RWMutex
	entries map[Name]Entry
}

// holdsNil reports whether v is a non-nil interface over a nil function or a
// nil pointer, such as VerifierFunc(nil): it compares unequal to nil, and
// calling it panics.
func holdsNil(v Verifier) bool {
	rv := reflect.ValueOf(v)
	return (rv.Kind() == reflect.Func || rv.Kind() == reflect.Pointer) && rv.IsNil()
}

// NewRegistry returns an empty registry: a build accepts no format until it
// registers one.
func NewRegistry() *Registry {
	return &Registry{entries: make(map[Name]Entry)}
}

// Register adds e. It refuses an entry without a name or class
// (ErrInvalidEntry), without claim declarations (ErrNoClaimDeclarations), with
// a claim the manifest claims registry does not know or allow under the
// declared class (ErrInvalidEntry), with a root purpose that is blank or
// "reference-signer" (ErrInvalidEntry), with a verifier that is a nil function
// or a nil pointer (ErrInvalidEntry), that is a release target without a
// verifier (ErrInvalidEntry), and a format already registered
// (ErrClassConflict under another class, ErrDuplicateFormat otherwise).
// Registering the same format and class again is refused, not ignored: two
// verifiers cannot be compared, so the caller learns that its entry is not
// the one in use. The first registration stands.
func (r *Registry) Register(e Entry) error {
	if strings.TrimSpace(string(e.Name)) == "" {
		return &Error{Format: e.Name, Err: ErrInvalidEntry, Detail: "the name is blank"}
	}
	if strings.TrimSpace(e.Class) == "" {
		return &Error{Format: e.Name, Err: ErrInvalidEntry, Detail: "the platform class is blank"}
	}
	if len(e.Claims) == 0 {
		return &Error{Format: e.Name, Err: ErrNoClaimDeclarations}
	}
	for _, name := range slices.Sorted(maps.Keys(e.Claims)) {
		class := e.Claims[name]
		claim, ok := claims.Lookup(name)
		if !ok {
			return &Error{Format: e.Name, Err: ErrInvalidEntry, Detail: fmt.Sprintf("claim %q is not a manifest claim", name)}
		}
		if !claim.Allows(class) {
			return &Error{Format: e.Name, Err: ErrInvalidEntry, Detail: fmt.Sprintf("claim %q cannot have class %q", name, class)}
		}
	}
	for _, purpose := range e.RootPurposes {
		if strings.TrimSpace(purpose) == "" {
			return &Error{Format: e.Name, Err: ErrInvalidEntry, Detail: "a root purpose is blank"}
		}
		if purpose == referenceSignerPurpose {
			return &Error{Format: e.Name, Err: ErrInvalidEntry, Detail: fmt.Sprintf("%q is the kind of a pinned reference signer key, not a root purpose", purpose)}
		}
	}
	if holdsNil(e.Verifier) {
		return &Error{Format: e.Name, Err: ErrInvalidEntry, Detail: fmt.Sprintf("the verifier is a nil %T", e.Verifier)}
	}
	if e.ReleaseTarget && e.Verifier == nil {
		return &Error{Format: e.Name, Err: ErrInvalidEntry, Detail: "a release target has no verifier"}
	}
	e.Claims = maps.Clone(e.Claims)
	e.RootPurposes = slices.Clone(e.RootPurposes)
	e.Registers = slices.Clone(e.Registers)

	r.mu.Lock()
	defer r.mu.Unlock()
	if have, ok := r.entries[e.Name]; ok {
		if have.Class != e.Class {
			return &Error{Format: e.Name, Err: ErrClassConflict, Detail: fmt.Sprintf("registered as %q, not %q", have.Class, e.Class)}
		}
		return &Error{Format: e.Name, Err: ErrDuplicateFormat}
	}
	r.entries[e.Name] = e
	return nil
}

// Lookup returns the entry of name, or an *Error wrapping ErrUnknownFormat
// that names it.
func (r *Registry) Lookup(name Name) (Entry, error) {
	if r == nil {
		return Entry{}, &Error{Format: name, Err: ErrUnknownFormat}
	}
	r.mu.RLock()
	e, ok := r.entries[name]
	r.mu.RUnlock()
	if !ok {
		return Entry{}, &Error{Format: name, Err: ErrUnknownFormat}
	}
	e.Claims = maps.Clone(e.Claims)
	e.RootPurposes = slices.Clone(e.RootPurposes)
	e.Registers = slices.Clone(e.Registers)
	return e, nil
}

// Class returns the platform class name is registered under.
func (r *Registry) Class(name Name) (string, bool) {
	e, err := r.Lookup(name)
	if err != nil {
		return "", false
	}
	return e.Class, true
}

// StartsAtBoot reports whether name is registered as a log format that
// starts at boot. An unregistered format, or one that declares nothing, does
// not.
func (r *Registry) StartsAtBoot(name Name) bool {
	e, err := r.Lookup(name)
	return err == nil && e.Log.StartsAtBoot
}

// RecordsExceptions reports whether name is registered as a log format that
// records policy exceptions. An unregistered format, or one that declares
// nothing, does not.
func (r *Registry) RecordsExceptions(name Name) bool {
	e, err := r.Lookup(name)
	return err == nil && e.Log.RecordsExceptions
}

// Names returns the registered formats, sorted.
func (r *Registry) Names() []Name {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Sorted(maps.Keys(r.entries))
}

// RootPurposes returns the root purposes the registered formats declare,
// sorted and without duplicates: those of every entry, or, given platform
// classes, those of the entries that carry evidence of one of them. An entry
// carries evidence when it has a Verifier; one without, such as a log format,
// anchors no evidence whatever purposes it declares.
func (r *Registry) RootPurposes(evidenceOf ...string) []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []string
	for _, e := range r.entries {
		if len(evidenceOf) > 0 && (e.Verifier == nil || !slices.Contains(evidenceOf, e.Class)) {
			continue
		}
		out = append(out, e.RootPurposes...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Verify appraises ev with its format's verifier. It refuses a format that is
// not registered (ErrUnknownFormat) or has no verifier (ErrNoVerifier), and a
// result that carries a claim the entry does not declare, or under another
// class (ErrUndeclaredClaim); each refusal names the format. The verifier's
// own error is returned as it is, so a protocol keeps its error types.
func (r *Registry) Verify(ctx context.Context, ev Evidence) (*Result, error) {
	e, err := r.Lookup(ev.Format)
	if err != nil {
		return nil, err
	}
	if e.Verifier == nil {
		return nil, &Error{Format: e.Name, Err: ErrNoVerifier}
	}
	res, err := e.Verifier.Verify(ctx, ev)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, &Error{Format: e.Name, Err: ErrNoResult}
	}
	for _, name := range slices.Sorted(maps.Keys(res.Claims)) {
		got := res.Claims[name]
		want, ok := e.Claims[name]
		if !ok {
			return nil, &Error{Format: e.Name, Err: ErrUndeclaredClaim, Detail: fmt.Sprintf("claim %q is not declared", name)}
		}
		if got != want {
			return nil, &Error{Format: e.Name, Err: ErrUndeclaredClaim, Detail: fmt.Sprintf("claim %q is declared as %q, not %q", name, want, got)}
		}
	}
	return res, nil
}
