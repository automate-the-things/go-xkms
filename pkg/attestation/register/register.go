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

// Package register is the one measurement register a launch is measured
// into, whatever the platform (SPEC row measurement-register,
// docs/plans/3797.md). A caller extends, reads and gives evidence through
// Register and does not know the platform behind it.
//
// A register is opened by class from a Registry of backends. The backend
// states its class and its boundary, which says who owns the register and
// whether the guest kernel can change it; no caller can set either. Both are
// labels: a Verifier derives them from the evidence and does not take the
// attester's word.
package register

import (
	"context"
	"crypto"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// Class names a kind of measurement register.
type Class string

// The classes the SPEC row names. A class can be opened once its backend is
// registered.
const (
	// ClassTPM is a PCR of a TPM device.
	ClassTPM Class = "tpm"
	// ClassSVSMVTPM is a PCR of the vTPM an SVSM runs inside an SEV-SNP
	// guest.
	ClassSVSMVTPM Class = "svsm-vtpm"
	// ClassReportBound is a register kept in the guest whose value an
	// SEV-SNP report binds in its report data.
	ClassReportBound Class = "report-bound"
	// ClassTDXRTMR is a TDX runtime measurement register.
	ClassTDXRTMR Class = "tdx-rtmr"
)

// Owner says whose platform holds a register.
type Owner string

const (
	// OwnerHost: the host holds the register and can stand in for it.
	OwnerHost Owner = "host"
	// OwnerGuest: the register is inside the confidential guest's boundary.
	OwnerGuest Owner = "guest"
)

// Boundary says who can change a register other than by extending it.
type Boundary struct {
	// Owner is the side that holds the register.
	Owner Owner
	// GuestKernelCanChange is true when the guest's kernel can set the
	// register to any value.
	GuestKernelCanChange bool
}

// boundaries fixes the boundary of every class the SPEC row names, so that a
// backend of one of them cannot state a stronger one.
var boundaries = map[Class]Boundary{
	ClassTPM:         {Owner: OwnerHost},
	ClassSVSMVTPM:    {Owner: OwnerGuest},
	ClassReportBound: {Owner: OwnerGuest, GuestKernelCanChange: true},
	ClassTDXRTMR:     {Owner: OwnerGuest},
}

// Evidence is what a register gives over a Verifier's nonce.
type Evidence struct {
	// Class and Boundary are the backend's labels. A Verifier checks them
	// against what it derives from the signed body.
	Class    Class
	Boundary Boundary
	// Format is the evidence format of Body.
	Format format.Name
	// Body is the signed body; it carries the nonce.
	Body []byte
	// Signature is the platform's signature over Body.
	Signature []byte
	// Certificates are the certificates of the key that signs Body, DER,
	// leaf first, where Body does not hold them. It is empty when the key
	// has none; a Verifier that needs a chain to its trust anchor refuses
	// such evidence.
	Certificates [][]byte
	// Bank is the hash algorithm of the bank Values were read from.
	Bank crypto.Hash
	// Values are the register values Body binds, by register index.
	Values map[int][]byte
	// Index is the index in Values of the register launches are extended
	// into; every other value is a further register Body covers. It is nil
	// for a class whose register has no index (report-bound). Like Class it
	// is a label: a Verifier replays the log to Values[*Index].
	Index *int
	// EventLog is the platform's own event log, as the platform reports it.
	// It is empty when the platform has none the caller can read. It is not
	// signed: a Verifier replays it to Values.
	EventLog []byte
}

// Register is one open measurement register. It is safe for concurrent use.
type Register interface {
	// Class is the register's class.
	Class() Class
	// Boundary says who owns the register and who can change it.
	Boundary() Boundary
	// Banks returns the hash algorithm of each bank the register keeps.
	Banks() []crypto.Hash
	// Read returns the register's value in bank. A bank the register does
	// not keep is refused with ErrUnknownBank.
	Read(ctx context.Context, bank crypto.Hash) ([]byte, error)
	// Extend hashes data with the hash of each bank and extends the digest
	// into that bank. Empty data is refused with ErrNoData.
	Extend(ctx context.Context, data []byte) error
	// Evidence returns signed evidence of the register's value over nonce.
	// An empty nonce is refused with ErrNoNonce.
	Evidence(ctx context.Context, nonce []byte) (*Evidence, error)
}

// Backend opens registers of one class.
type Backend interface {
	// Class is the class of every register the backend opens.
	Class() Class
	// Boundary is the boundary of every register the backend opens.
	Boundary() Boundary
	// Open opens the register.
	Open(ctx context.Context) (Register, error)
}

// The package's refusals. Each is returned inside an *Error that names the
// class.
var (
	// ErrUnknownClass: no backend is registered for the class.
	ErrUnknownClass = errors.New("register: unknown class")
	// ErrInvalidBackend: the backend is nil, or states no class or no known
	// owner.
	ErrInvalidBackend = errors.New("register: invalid backend")
	// ErrDuplicateClass: a backend is already registered for the class.
	ErrDuplicateClass = errors.New("register: class already registered")
	// ErrBoundaryMismatch: the backend states a boundary its class does not
	// have.
	ErrBoundaryMismatch = errors.New("register: boundary is not the class's")
	// ErrRegisterMismatch: a backend opened a register that states another
	// class or boundary than the backend, or none at all.
	ErrRegisterMismatch = errors.New("register: opened register is not the backend's")
	// ErrUnknownBank: the register does not keep the bank.
	ErrUnknownBank = errors.New("register: unknown bank")
	// ErrNoData: there is nothing to extend.
	ErrNoData = errors.New("register: no data to extend")
	// ErrNoNonce: evidence was asked for without a nonce.
	ErrNoNonce = errors.New("register: no nonce")
	// ErrInvalidConfig: a backend's configuration cannot be used.
	ErrInvalidConfig = errors.New("register: invalid configuration")
	// ErrDevice: the platform's device failed.
	ErrDevice = errors.New("register: device failed")
	// ErrEvidence: the device's evidence does not bind the nonce and the
	// values read.
	ErrEvidence = errors.New("register: evidence is not bound")
)

// Error is a refusal or a failure that names the register class it concerns.
type Error struct {
	Class Class
	// Err is one of the package's sentinels.
	Err error
	// Detail says what failed, when Err alone does not.
	Detail string
	// Cause is the underlying error, if any.
	Cause error
}

// Error implements error.
func (e *Error) Error() string {
	msg := e.Err.Error() + ": " + strconv.Quote(string(e.Class))
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	if e.Cause != nil {
		msg += ": " + e.Cause.Error()
	}
	return msg
}

// Unwrap returns the sentinel and the cause.
func (e *Error) Unwrap() []error {
	if e.Cause == nil {
		return []error{e.Err}
	}
	return []error{e.Err, e.Cause}
}

// Registry holds the registered backends by class. It is safe for concurrent
// use.
type Registry struct {
	mu       sync.RWMutex
	backends map[Class]entry
}

// entry is a backend with the class and boundary it stated when registered.
type entry struct {
	backend  Backend
	boundary Boundary
}

// NewRegistry returns an empty registry: no class can be opened until its
// backend is registered.
func NewRegistry() *Registry {
	return &Registry{backends: make(map[Class]entry)}
}

// Register adds a backend under the class it states. It refuses a backend
// that states no class or no known owner (ErrInvalidBackend), one of a class
// the SPEC row names that states another boundary than the class has
// (ErrBoundaryMismatch), and a class already registered (ErrDuplicateClass).
func (r *Registry) Register(b Backend) error {
	if b == nil {
		return &Error{Err: ErrInvalidBackend, Detail: "the backend is nil"}
	}
	class, boundary := b.Class(), b.Boundary()
	if strings.TrimSpace(string(class)) == "" {
		return &Error{Class: class, Err: ErrInvalidBackend, Detail: "the class is blank"}
	}
	if boundary.Owner != OwnerHost && boundary.Owner != OwnerGuest {
		return &Error{Class: class, Err: ErrInvalidBackend, Detail: "unknown owner " + strconv.Quote(string(boundary.Owner))}
	}
	if want, ok := boundaries[class]; ok && boundary != want {
		return &Error{Class: class, Err: ErrBoundaryMismatch}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.backends[class]; ok {
		return &Error{Class: class, Err: ErrDuplicateClass}
	}
	r.backends[class] = entry{backend: b, boundary: boundary}
	return nil
}

// Classes returns the registered classes, sorted.
func (r *Registry) Classes() []Class {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Sorted(maps.Keys(r.backends))
}

// Open opens the register of class. A class with no backend is refused with
// ErrUnknownClass; no other class is tried. A register that states another
// class or boundary than its backend registered is refused with
// ErrRegisterMismatch.
func (r *Registry) Open(ctx context.Context, class Class) (Register, error) {
	r.mu.RLock()
	e, ok := r.backends[class]
	r.mu.RUnlock()
	if !ok {
		return nil, &Error{Class: class, Err: ErrUnknownClass}
	}
	reg, err := e.backend.Open(ctx)
	if err != nil {
		return nil, err
	}
	if reg == nil {
		return nil, &Error{Class: class, Err: ErrRegisterMismatch, Detail: "the backend opened no register"}
	}
	if got := reg.Class(); got != class {
		return nil, &Error{Class: class, Err: ErrRegisterMismatch, Detail: "it states class " + strconv.Quote(string(got))}
	}
	if reg.Boundary() != e.boundary {
		return nil, &Error{Class: class, Err: ErrRegisterMismatch, Detail: "it states another boundary"}
	}
	return reg, nil
}
