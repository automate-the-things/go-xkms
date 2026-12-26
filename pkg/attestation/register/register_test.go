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

package register

import (
	"context"
	"crypto"
	"errors"
	"slices"
	"testing"
)

// fakeRegister states what it is told to; only the registry's tests use it.
type fakeRegister struct {
	class    Class
	boundary Boundary
}

func (f *fakeRegister) Class() Class         { return f.class }
func (f *fakeRegister) Boundary() Boundary   { return f.boundary }
func (f *fakeRegister) Banks() []crypto.Hash { return nil }
func (f *fakeRegister) Read(context.Context, crypto.Hash) ([]byte, error) {
	return nil, errors.ErrUnsupported
}
func (f *fakeRegister) Extend(context.Context, []byte) error { return errors.ErrUnsupported }
func (f *fakeRegister) Evidence(context.Context, []byte) (*Evidence, error) {
	return nil, errors.ErrUnsupported
}

type fakeBackend struct {
	class    Class
	boundary Boundary
	opened   Register
	err      error
}

func (f *fakeBackend) Class() Class                           { return f.class }
func (f *fakeBackend) Boundary() Boundary                     { return f.boundary }
func (f *fakeBackend) Open(context.Context) (Register, error) { return f.opened, f.err }

// requireRefusal fails unless err is an *Error of class wrapping want.
func requireRefusal(t *testing.T, err error, class Class, want error) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || !errors.Is(err, want) {
		t.Fatalf("error = %v, want an *Error wrapping %v", err, want)
	}
	if e.Class != class {
		t.Fatalf("error names class %q, want %q", e.Class, class)
	}
}

func TestRegistry_OpensTheClassAsked(t *testing.T) {
	guest := Boundary{Owner: OwnerGuest}
	tdx := &fakeRegister{class: ClassTDXRTMR, boundary: guest}
	other := &fakeRegister{class: "new-platform", boundary: guest}
	r := NewRegistry()
	for _, reg := range []*fakeRegister{tdx, other} {
		if err := r.Register(&fakeBackend{class: reg.class, boundary: reg.boundary, opened: reg}); err != nil {
			t.Fatalf("Register(%s): %v", reg.class, err)
		}
	}
	if got, want := r.Classes(), []Class{"new-platform", ClassTDXRTMR}; !slices.Equal(got, want) {
		t.Fatalf("Classes = %v, want %v", got, want)
	}
	for _, want := range []*fakeRegister{tdx, other} {
		got, err := r.Open(t.Context(), want.class)
		if err != nil {
			t.Fatalf("Open(%s): %v", want.class, err)
		}
		if got != Register(want) {
			t.Fatalf("Open(%s) returned another backend's register", want.class)
		}
	}
}

func TestRegistry_UnknownClassRefused(t *testing.T) {
	r := NewRegistry()
	reg := &fakeRegister{class: ClassTPM, boundary: Boundary{Owner: OwnerHost}}
	if err := r.Register(&fakeBackend{class: reg.class, boundary: reg.boundary, opened: reg}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	for _, class := range []Class{"", "TPM", ClassTDXRTMR, "no-such-class"} {
		got, err := r.Open(t.Context(), class)
		requireRefusal(t, err, class, ErrUnknownClass)
		if got != nil {
			t.Fatalf("Open(%q) fell back to a register of class %q", class, got.Class())
		}
	}
}

func TestRegistry_RegisterRefusals(t *testing.T) {
	host, guest := Boundary{Owner: OwnerHost}, Boundary{Owner: OwnerGuest}
	for name, tc := range map[string]struct {
		backend Backend
		class   Class
		want    error
	}{
		"nil":                       {nil, "", ErrInvalidBackend},
		"blank class":               {&fakeBackend{class: " ", boundary: host}, " ", ErrInvalidBackend},
		"no owner":                  {&fakeBackend{class: "new"}, "new", ErrInvalidBackend},
		"unknown owner":             {&fakeBackend{class: "new", boundary: Boundary{Owner: "vendor"}}, "new", ErrInvalidBackend},
		"tpm as guest-owned":        {&fakeBackend{class: ClassTPM, boundary: guest}, ClassTPM, ErrBoundaryMismatch},
		"svsm-vtpm as host-owned":   {&fakeBackend{class: ClassSVSMVTPM, boundary: host}, ClassSVSMVTPM, ErrBoundaryMismatch},
		"tdx-rtmr as host-owned":    {&fakeBackend{class: ClassTDXRTMR, boundary: host}, ClassTDXRTMR, ErrBoundaryMismatch},
		"report-bound as protected": {&fakeBackend{class: ClassReportBound, boundary: guest}, ClassReportBound, ErrBoundaryMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			r := NewRegistry()
			requireRefusal(t, r.Register(tc.backend), tc.class, tc.want)
			if got := r.Classes(); len(got) != 0 {
				t.Fatalf("a refused backend was registered: %v", got)
			}
		})
	}
}

func TestRegistry_DuplicateClassRefused(t *testing.T) {
	host := Boundary{Owner: OwnerHost}
	first := &fakeRegister{class: ClassTPM, boundary: host}
	r := NewRegistry()
	if err := r.Register(&fakeBackend{class: ClassTPM, boundary: host, opened: first}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	second := &fakeRegister{class: ClassTPM, boundary: host}
	requireRefusal(t, r.Register(&fakeBackend{class: ClassTPM, boundary: host, opened: second}), ClassTPM, ErrDuplicateClass)
	got, err := r.Open(t.Context(), ClassTPM)
	if err != nil || got != Register(first) {
		t.Fatalf("Open = %v, %v, want the first backend's register", got, err)
	}
}

func TestRegistry_OpenRefusesWhatTheBackendDidNotState(t *testing.T) {
	guest := Boundary{Owner: OwnerGuest}
	for name, opened := range map[string]Register{
		"nothing":          nil,
		"another class":    &fakeRegister{class: ClassTDXRTMR, boundary: guest},
		"another boundary": &fakeRegister{class: "new", boundary: Boundary{Owner: OwnerHost}},
	} {
		t.Run(name, func(t *testing.T) {
			r := NewRegistry()
			if err := r.Register(&fakeBackend{class: "new", boundary: guest, opened: opened}); err != nil {
				t.Fatalf("Register: %v", err)
			}
			got, err := r.Open(t.Context(), "new")
			requireRefusal(t, err, "new", ErrRegisterMismatch)
			if got != nil {
				t.Fatal("Open returned the refused register")
			}
		})
	}
}

func TestRegistry_OpenReturnsTheBackendsError(t *testing.T) {
	cause := errors.New("no such device")
	r := NewRegistry()
	if err := r.Register(&fakeBackend{class: "new", boundary: Boundary{Owner: OwnerGuest}, err: cause}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if got, err := r.Open(t.Context(), "new"); got != nil || !errors.Is(err, cause) {
		t.Fatalf("Open = %v, %v, want the backend's error", got, err)
	}
}

func TestError_NamesClassDetailAndCause(t *testing.T) {
	cause := errors.New("boom")
	err := &Error{Class: ClassTPM, Err: ErrDevice, Detail: "read PCR 14", Cause: cause}
	if got, want := err.Error(), `register: device failed: "tpm": read PCR 14: boom`; got != want {
		t.Fatalf("Error = %q, want %q", got, want)
	}
	if !errors.Is(err, ErrDevice) || !errors.Is(err, cause) {
		t.Fatal("Error does not wrap its sentinel and its cause")
	}
}
