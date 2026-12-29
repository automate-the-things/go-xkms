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

package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"log/slog"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/jeremyhahn/go-xkms/pkg/pkcs11/module"
)

// initializeArgs mirrors CK_C_INITIALIZE_ARGS (PKCS#11 v3.2 §5.6.1): four
// mutex callbacks, the flags word and pReserved.
type initializeArgs struct {
	createMutex  unsafe.Pointer
	destroyMutex unsafe.Pointer
	lockMutex    unsafe.Pointer
	unlockMutex  unsafe.Pointer
	flags        uint64
	reserved     unsafe.Pointer
}

// ckfOSLockingOK is CKF_OS_LOCKING_OK (v3.2 §5.6.1).
const ckfOSLockingOK = 0x00000002

// callbackStandIn gives the mutex callbacks a valid, non-NULL address. The
// module only checks whether each one is NULL and never calls them.
var callbackStandIn byte

// captureLog sends the default logger to the returned buffer until the test
// ends.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	logger, out, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() {
		slog.SetDefault(logger)
		// slog.SetDefault redirected the log package as well.
		log.SetOutput(out)
		log.SetFlags(flags)
	})
	return &buf
}

// requireOneRefusal requires that got is one logged refusal of C_Initialize that
// names cause.
func requireOneRefusal(t *testing.T, got, cause string) {
	t.Helper()
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "pkcs11: cannot initialize the module") || !strings.Contains(got, cause) {
		t.Fatalf("C_Initialize logged %q, want one refusal that names %q", got, cause)
	}
}

// TestInitialize_LogsWhyItRefused: a CK_RV cannot carry the reason, and the
// application prints only its own message, so C_Initialize logs it.
func TestInitialize_LogsWhyItRefused(t *testing.T) {
	t.Setenv("XKMS_PKCS11_MODE", "remote")
	t.Setenv("XKMS_PKCS11_TARGET", "xkms.example.com:9443")
	t.Setenv("XKMS_PKCS11_TLS_ENABLED", "false")
	t.Setenv("XKMS_PKCS11_ALLOW_INSECURE_TRANSPORT", "false")
	module.ResetGlobalModule()
	t.Cleanup(module.ResetGlobalModule)

	logged := captureLog(t)
	fn := reflect.ValueOf(C_Initialize)
	out := fn.Call([]reflect.Value{reflect.Zero(fn.Type().In(0))})
	if rv := module.CK_RV(out[0].Uint()); rv != module.CKR_GENERAL_ERROR {
		t.Fatalf("C_Initialize(remote target without TLS) = %s, want CKR_GENERAL_ERROR", rv)
	}
	got := logged.String()
	if !strings.Contains(got, "pkcs11: cannot initialize the module") || !strings.Contains(got, module.ErrInsecureRemoteTarget.Error()) {
		t.Fatalf("C_Initialize logged %q, want the refusal and %q", got, module.ErrInsecureRemoteTarget)
	}
}

// TestInitialize_LogHidesTargetCredentials: the logged refusal names the host
// of the target and none of its credentials.
func TestInitialize_LogHidesTargetCredentials(t *testing.T) {
	for _, target := range []string{
		"mcp://alice:secret@kms.example:9444",
		"rest://alice@kms.example:9444?key=secret",
	} {
		t.Run(target[:strings.Index(target, ":")], func(t *testing.T) {
			t.Setenv("XKMS_PKCS11_MODE", "remote")
			t.Setenv("XKMS_PKCS11_TARGET", target)
			t.Setenv("XKMS_PKCS11_TLS_ENABLED", "false")
			t.Setenv("XKMS_PKCS11_ALLOW_INSECURE_TRANSPORT", "false")
			module.ResetGlobalModule()
			t.Cleanup(module.ResetGlobalModule)

			logged := captureLog(t)
			fn := reflect.ValueOf(C_Initialize)
			out := fn.Call([]reflect.Value{reflect.Zero(fn.Type().In(0))})
			if rv := module.CK_RV(out[0].Uint()); rv != module.CKR_GENERAL_ERROR {
				t.Fatalf("C_Initialize = %s, want CKR_GENERAL_ERROR", rv)
			}
			got := logged.String()
			if !strings.Contains(got, "kms.example:9444") {
				t.Errorf("C_Initialize logged %q, want the host of the target", got)
			}
			if strings.Contains(got, "alice") || strings.Contains(got, "secret") {
				t.Errorf("C_Initialize logged the credentials of the target: %q", got)
			}
		})
	}
}

// TestInitialize_RefusesMalformedArguments pins C_Initialize's refusals of
// CK_C_INITIALIZE_ARGS (v3.2 §5.6.1), each answered before the module is
// touched: a non-NULL pReserved and a partial callback set are
// CKR_ARGUMENTS_BAD, and a full callback set without CKF_OS_LOCKING_OK is
// CKR_CANT_LOCK, because the module never calls application mutexes. Each one is
// logged with its cause.
func TestInitialize_RefusesMalformedArguments(t *testing.T) {
	cb := unsafe.Pointer(&callbackStandIn)
	tests := []struct {
		name string
		args initializeArgs
		want module.CK_RV
		// logged is a piece of the cause the refusal logs.
		logged string
	}{
		{"reserved pointer set", initializeArgs{reserved: cb, flags: ckfOSLockingOK}, module.CKR_ARGUMENTS_BAD, "pReserved"},
		{"only CreateMutex", initializeArgs{createMutex: cb}, module.CKR_ARGUMENTS_BAD, "some, but not all"},
		{"three of four callbacks", initializeArgs{createMutex: cb, destroyMutex: cb, lockMutex: cb, flags: ckfOSLockingOK}, module.CKR_ARGUMENTS_BAD, "some, but not all"},
		{"CreateMutex missing only", initializeArgs{destroyMutex: cb, lockMutex: cb, unlockMutex: cb}, module.CKR_ARGUMENTS_BAD, "some, but not all"},
		{"all callbacks without OS locking", initializeArgs{createMutex: cb, destroyMutex: cb, lockMutex: cb, unlockMutex: cb}, module.CKR_CANT_LOCK, "CKF_OS_LOCKING_OK"},
	}
	ft := reflect.TypeOf(C_Initialize)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logged := captureLog(t)
			args := tt.args
			out := reflect.ValueOf(C_Initialize).Call([]reflect.Value{
				reflect.ValueOf(unsafe.Pointer(&args)).Convert(ft.In(0)),
			})
			if rv := module.CK_RV(out[0].Uint()); rv != tt.want {
				t.Fatalf("C_Initialize(%s) = %s, want %s", tt.name, rv, tt.want)
			}
			requireOneRefusal(t, logged.String(), tt.logged)
		})
	}
}

// panickingTransport is a transport whose Connect panics with value. The other
// methods are never called.
type panickingTransport struct {
	module.PKCS11Transport
	value any
}

// Connect implements module.PKCS11Transport.
func (p panickingTransport) Connect(context.Context) error { panic(p.value) }

// declaredRuntimeError implements runtime.Error outside the runtime.
type declaredRuntimeError struct{ text string }

func (e declaredRuntimeError) Error() string { return e.text }
func (declaredRuntimeError) RuntimeError()   {}

var _ runtime.Error = declaredRuntimeError{}

// TestInitialize_LogsARecoveredPanic: a panic is answered with
// CKR_FUNCTION_FAILED and logged. Only the text of an error the Go runtime
// declares is shown: any other panic value may repeat the target or a PIN.
func TestInitialize_LogsARecoveredPanic(t *testing.T) {
	tests := []struct {
		name   string
		client module.PKCS11Transport
		logged string
	}{
		{"runtime error", struct{ module.PKCS11Transport }{}, "nil pointer dereference"},
		{"text", panickingTransport{value: "dial alice:secret@kms.example"}, "a panic of type string"},
		{"error", panickingTransport{value: errors.New("dial alice:secret@kms.example")}, "a panic of type *errors.errorString"},
		{"runtime error type", panickingTransport{value: &runtime.PanicNilError{}}, "panic called with nil argument"},
		{"declared runtime error", panickingTransport{value: declaredRuntimeError{"dial alice:secret@kms.example"}}, "a panic of type main.declaredRuntimeError"},
		{"pointer to a declared runtime error", panickingTransport{value: &declaredRuntimeError{"dial alice:secret@kms.example"}}, "a panic of type *main.declaredRuntimeError"},
		{"embedded runtime error", panickingTransport{value: struct{ runtime.Error }{declaredRuntimeError{"dial alice:secret@kms.example"}}}, "a panic of type struct { runtime.Error }"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("XKMS_PKCS11_MODE", "remote")
			m, err := module.New(module.WithClient(tt.client), module.WithConfig(module.DefaultConfig()))
			if err != nil {
				t.Fatal(err)
			}
			module.ResetGlobalModule()
			module.SetGlobalModule(m)
			t.Cleanup(module.ResetGlobalModule)

			logged := captureLog(t)
			fn := reflect.ValueOf(C_Initialize)
			out := fn.Call([]reflect.Value{reflect.Zero(fn.Type().In(0))})
			if rv := module.CK_RV(out[0].Uint()); rv != module.CKR_FUNCTION_FAILED {
				t.Fatalf("C_Initialize = %s, want CKR_FUNCTION_FAILED", rv)
			}
			got := logged.String()
			requireOneRefusal(t, got, tt.logged)
			if strings.Contains(got, "alice") || strings.Contains(got, "secret") {
				t.Errorf("C_Initialize logged the text of the panic: %q", got)
			}
		})
	}
}

// panickingHandler is a log handler that panics on every record.
type panickingHandler struct{ records *int }

func (panickingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h panickingHandler) WithAttrs([]slog.Attr) slog.Handler     { return h }
func (h panickingHandler) WithGroup(string) slog.Handler          { return h }
func (h panickingHandler) Handle(context.Context, slog.Record) error {
	*h.records++
	panic("the log handler panics")
}

// TestInitialize_AnswersWhenTheLogHandlerPanics: the panic of a log handler
// stays inside C_Initialize, and the module answers the next call.
func TestInitialize_AnswersWhenTheLogHandlerPanics(t *testing.T) {
	t.Setenv("XKMS_PKCS11_MODE", "remote")
	args := initializeArgs{reserved: unsafe.Pointer(&callbackStandIn)}
	fn := reflect.ValueOf(C_Initialize)
	argType := fn.Type().In(0)
	tests := []struct {
		name string
		args reflect.Value
		// next is the answer of a later call, with a handler that works.
		next module.CK_RV
	}{
		{"arguments", reflect.ValueOf(unsafe.Pointer(&args)).Convert(argType), module.CKR_ARGUMENTS_BAD},
		{"connect", reflect.Zero(argType), module.CKR_FUNCTION_FAILED},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := module.New(module.WithClient(panickingTransport{value: "connect"}), module.WithConfig(module.DefaultConfig()))
			if err != nil {
				t.Fatal(err)
			}
			module.ResetGlobalModule()
			module.SetGlobalModule(m)
			t.Cleanup(module.ResetGlobalModule)

			logged := captureLog(t)
			working := slog.Default()
			records := 0
			slog.SetDefault(slog.New(panickingHandler{&records}))
			if rv := module.CK_RV(fn.Call([]reflect.Value{tt.args})[0].Uint()); rv != module.CKR_FUNCTION_FAILED {
				t.Fatalf("C_Initialize = %s, want CKR_FUNCTION_FAILED", rv)
			}
			if records == 0 {
				t.Fatal("the log handler was not called")
			}

			slog.SetDefault(working)
			if rv := module.CK_RV(fn.Call([]reflect.Value{tt.args})[0].Uint()); rv != tt.next {
				t.Fatalf("the next C_Initialize = %s, want %s", rv, tt.next)
			}
			requireOneRefusal(t, logged.String(), "")
		})
	}
}

// TestInitialize_LogsEachHardeningRefusal: the process is hardened once, and
// each call that is refused because of it logs the cause.
func TestInitialize_LogsEachHardeningRefusal(t *testing.T) {
	attempts := 0
	original := hardenProcess
	t.Cleanup(func() { hardenProcess = original })
	hardenProcess = hardenOnce(func() error {
		attempts++
		return errors.New("the kernel refuses the core limit")
	})

	fn := reflect.ValueOf(C_Initialize)
	for range 2 {
		logged := captureLog(t)
		out := fn.Call([]reflect.Value{reflect.Zero(fn.Type().In(0))})
		if rv := module.CK_RV(out[0].Uint()); rv != module.CKR_GENERAL_ERROR {
			t.Fatalf("C_Initialize = %s, want CKR_GENERAL_ERROR", rv)
		}
		requireOneRefusal(t, logged.String(), "the kernel refuses the core limit")
	}
	if attempts != 1 {
		t.Errorf("the process was hardened %d times, want once", attempts)
	}
}
