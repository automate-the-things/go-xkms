package pkcs11

import (
	"errors"
	"strconv"
)

// ErrUnsupportedPlatform reports that the provider cannot load a PKCS#11
// module on this platform: only Linux is supported.
var ErrUnsupportedPlatform = errors.New("pkcs11: the PKCS#11 provider is not available on this platform")

// PlatformError is the error behind [ErrUnsupportedPlatform].
type PlatformError struct {
	// GOOS is the platform the program was built for.
	GOOS string
}

// Error implements error.
func (e *PlatformError) Error() string {
	return ErrUnsupportedPlatform.Error() + ": " + strconv.Quote(e.GOOS)
}

// Is reports whether target is [ErrUnsupportedPlatform].
func (e *PlatformError) Is(target error) bool { return target == ErrUnsupportedPlatform }

// The reasons a module is refused. Each reaches the caller as a [ModuleError].
var (
	// ErrModulePath reports a module that is not named by an absolute path.
	ErrModulePath = errors.New("pkcs11: a module is named by its absolute path")

	// ErrModuleLoad reports a file the C library's loader did not load.
	ErrModuleLoad = errors.New("pkcs11: the module could not be loaded")

	// ErrNoFunctionList reports a library that gives no PKCS#11 function list.
	ErrNoFunctionList = errors.New("pkcs11: the library gives no PKCS#11 function list")

	// ErrNoOSLocking reports a module that cannot use the operating system's
	// locks (CKR_CANT_LOCK), so it cannot be called from several threads.
	ErrNoOSLocking = errors.New("pkcs11: the module cannot use the operating system's locks")
)

// ModuleError refuses a module. It matches its Reason and, where there is
// one, the underlying error.
type ModuleError struct {
	// Path is the path the caller named the module by.
	Path string
	// Reason is [ErrModulePath], [ErrModuleLoad], [ErrNoFunctionList] or
	// [ErrNoOSLocking].
	Reason error
	// Err is the underlying error, or nil.
	Err error
}

// Error implements error.
func (e *ModuleError) Error() string {
	s := e.Reason.Error() + ": " + strconv.Quote(e.Path)
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

// Unwrap returns the reason and the underlying error.
func (e *ModuleError) Unwrap() []error {
	if e.Err == nil {
		return []error{e.Reason}
	}
	return []error{e.Reason, e.Err}
}

// ErrTokenFailed reports a PKCS#11 function that did not answer CKR_OK.
var ErrTokenFailed = errors.New("pkcs11: a PKCS#11 function failed")

// TokenError is the error behind [ErrTokenFailed].
type TokenError struct {
	// Function is the name of the function, such as "C_Initialize".
	Function string
	// Value is the return value (CK_RV) it answered.
	Value uint64
}

// Error implements error.
func (e *TokenError) Error() string {
	return ErrTokenFailed.Error() + ": " + e.Function + " answered 0x" + strconv.FormatUint(e.Value, 16)
}

// Is reports whether target is [ErrTokenFailed].
func (e *TokenError) Is(target error) bool { return target == ErrTokenFailed }

// ErrLockedMemory reports that the provider could not map or lock the memory
// it hands to the module. The error joins it with the allocator's error.
var ErrLockedMemory = errors.New("pkcs11: no locked memory for a call into the module")
