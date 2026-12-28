package pkcs11

import (
	"encoding/hex"
	"errors"
	"strconv"

	enclave "github.com/jeremyhahn/go-enclave"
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

// ErrConfig reports a [Config] that cannot name a token and a key.
var ErrConfig = errors.New("pkcs11: the configuration is refused")

// ConfigError is the error behind [ErrConfig].
type ConfigError struct {
	// Field is the member of [Config].
	Field string
	// Reason says what is wrong with it.
	Reason string
}

// Error implements error.
func (e *ConfigError) Error() string { return ErrConfig.Error() + ": " + e.Field + ": " + e.Reason }

// Is reports whether target is [ErrConfig].
func (e *ConfigError) Is(target error) bool { return target == ErrConfig }

// The reasons no token is chosen. Each reaches the caller as a
// [TokenSelectionError].
var (
	// ErrTokenNotFound reports that no token has the label and serial number.
	ErrTokenNotFound = errors.New("pkcs11: no token matches")

	// ErrTokenAmbiguous reports that several tokens do.
	ErrTokenAmbiguous = errors.New("pkcs11: more than one token matches")
)

// TokenSelectionError reports that not exactly one token matches.
type TokenSelectionError struct {
	// Label and Serial are what was looked for. An empty one was not.
	Label, Serial string
	// Reason is [ErrTokenNotFound] or [ErrTokenAmbiguous].
	Reason error
}

// Error implements error.
func (e *TokenSelectionError) Error() string {
	return e.Reason.Error() + ": label " + strconv.Quote(e.Label) + ", serial number " + strconv.Quote(e.Serial)
}

// Unwrap returns the reason.
func (e *TokenSelectionError) Unwrap() error { return e.Reason }

// ErrMechanismUnsupported reports a mechanism the provider does not know, or
// one the token does not offer for the size of the key in both directions.
var ErrMechanismUnsupported = errors.New("pkcs11: the mechanism is not supported")

// MechanismError is the error behind [ErrMechanismUnsupported].
type MechanismError struct {
	// Mechanism is the CK_MECHANISM_TYPE.
	Mechanism uint64
	// KeyBits is the size of the key.
	KeyBits int
}

// Error implements error.
func (e *MechanismError) Error() string {
	return ErrMechanismUnsupported.Error() + ": 0x" + strconv.FormatUint(e.Mechanism, 16) +
		" with a key of " + strconv.Itoa(e.KeyBits) + " bits"
}

// Is reports whether target is [ErrMechanismUnsupported].
func (e *MechanismError) Is(target error) bool { return target == ErrMechanismUnsupported }

// The refusals of a PIN that is there or missing against what the token takes.
var (
	// ErrPINRequired reports a token that needs a PIN and was given none.
	ErrPINRequired = errors.New("pkcs11: the token needs a PIN")

	// ErrPINNotAccepted reports a PIN for a token that asks for it on a path
	// of its own, such as a keypad.
	ErrPINNotAccepted = errors.New("pkcs11: the token asks for the PIN itself and takes none from the program")
)

// The reasons no key is chosen. Each reaches the caller as a
// [KeySelectionError].
var (
	// ErrKeyNotFound reports that the token shows no secret key with the CKA_ID.
	ErrKeyNotFound = errors.New("pkcs11: the token holds no secret key with this CKA_ID")

	// ErrKeyAmbiguous reports that it shows several.
	ErrKeyAmbiguous = errors.New("pkcs11: the token holds more than one secret key with this CKA_ID")
)

// KeySelectionError reports that not exactly one key has the CKA_ID.
type KeySelectionError struct {
	// ID is the CKA_ID.
	ID []byte
	// Reason is [ErrKeyNotFound] or [ErrKeyAmbiguous].
	Reason error
}

// Error implements error.
func (e *KeySelectionError) Error() string { return e.Reason.Error() + ": " + hex.EncodeToString(e.ID) }

// Unwrap returns the reason.
func (e *KeySelectionError) Unwrap() error { return e.Reason }

// ErrKeyRefused reports a key that is not held the way [Open] asks.
var ErrKeyRefused = errors.New("pkcs11: the key is refused")

// KeyRefusedError is the error behind [ErrKeyRefused].
type KeyRefusedError struct {
	// ID is the CKA_ID of the key.
	ID []byte
	// Attribute is the name of the attribute, such as "CKA_EXTRACTABLE".
	Attribute string
	// Disclosed is whether the token gave the attribute's value.
	Disclosed bool
}

// Error implements error.
func (e *KeyRefusedError) Error() string {
	s := ErrKeyRefused.Error() + ": " + hex.EncodeToString(e.ID) + ": " + e.Attribute
	if e.Disclosed {
		return s + " is not as required"
	}
	return s + " is not disclosed by the token"
}

// Is reports whether target is [ErrKeyRefused].
func (e *KeyRefusedError) Is(target error) bool { return target == ErrKeyRefused }

// ErrMechanismRefused reports a token that offers the mechanism and does not
// use it as the provider needs: it wants a nonce of its own, or another tag.
var ErrMechanismRefused = errors.New("pkcs11: the token does not use the mechanism as the provider needs")

// MechanismRefusedError is the error behind [ErrMechanismRefused].
type MechanismRefusedError struct {
	// Reason says what the token did.
	Reason string
	// Err is the token's answer, or nil.
	Err error
}

// Error implements error.
func (e *MechanismRefusedError) Error() string {
	s := ErrMechanismRefused.Error() + ": " + e.Reason
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

// Is reports whether target is [ErrMechanismRefused].
func (e *MechanismRefusedError) Is(target error) bool { return target == ErrMechanismRefused }

// Unwrap returns the token's answer.
func (e *MechanismRefusedError) Unwrap() error { return e.Err }

// ErrKeySize reports a key that Protect does not seal.
var ErrKeySize = errors.New("pkcs11: a key to seal is 1 to 128 bytes long")

// KeySizeError is the error behind [ErrKeySize].
type KeySizeError struct {
	// Len is the length of the key.
	Len int
}

// Error implements error.
func (e *KeySizeError) Error() string {
	return ErrKeySize.Error() + ": got " + strconv.Itoa(e.Len)
}

// Is reports whether target is [ErrKeySize].
func (e *KeySizeError) Is(target error) bool { return target == ErrKeySize }

// authError refuses a blob. It matches [enclave.ErrSealedAuthentication] and
// what showed that the blob does not open.
type authError struct {
	reason string
	err    error
}

func (e *authError) Error() string {
	s := enclave.ErrSealedAuthentication.Error() + ": pkcs11: " + e.reason
	if e.err != nil {
		s += ": " + e.err.Error()
	}
	return s
}

func (e *authError) Is(target error) bool { return target == enclave.ErrSealedAuthentication }

func (e *authError) Unwrap() error { return e.err }

// ErrLoginLost reports that the token was reset or removed, or that another
// part of the program logged out. The [Token] is of no more use: it does not
// have the PIN, and never logs in again. The program calls [Open] anew. The
// first error after the loss joins it with the token's answer.
var ErrLoginLost = errors.New("pkcs11: the login to the token is gone")

// ErrClosed reports a [Token] that was closed.
var ErrClosed = errors.New("pkcs11: the token is closed")

// ErrLockedMemory reports that the provider could not map or lock the memory
// it hands to the module. The error joins it with the allocator's error.
var ErrLockedMemory = errors.New("pkcs11: no locked memory for a call into the module")
