// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

//go:build pkcs11

package pkcs11

import (
	"errors"

	"github.com/miekg/pkcs11"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

var (
	// ErrUnsupportedKeyAlgorithm is returned when an unsupported key algorithm is requested.
	ErrUnsupportedKeyAlgorithm = errors.New("pkcs11: unsupported key algorithm")

	// ErrUnsupportedOperation is returned when an operation is not supported by the PKCS#11 backend.
	ErrUnsupportedOperation = errors.New("pkcs11: unsupported operation")

	// ErrInvalidSOPIN is returned when the Security Officer PIN is invalid.
	ErrInvalidSOPIN = errors.New("pkcs11: invalid security officer pin")

	// ErrInvalidUserPIN is returned when the user PIN is invalid.
	ErrInvalidUserPIN = errors.New("pkcs11: invalid user pin")

	// ErrInvalidTokenLabel is returned when the token label is invalid or empty.
	ErrInvalidTokenLabel = errors.New("pkcs11: invalid token label")

	// ErrInvalidSOPINLength is returned when the SO PIN is too short.
	// PKCS#11 typically requires PINs to be at least 4 characters.
	ErrInvalidSOPINLength = errors.New("pkcs11: invalid SO pin length, must be at least 4 characters")

	// ErrInvalidPINLength is returned when the user PIN is too short.
	// PKCS#11 typically requires PINs to be at least 4 characters.
	ErrInvalidPINLength = errors.New("pkcs11: invalid pin length, must be at least 4 characters")

	// ErrNotInitialized is returned when the token has not been initialized.
	ErrNotInitialized = errors.New("pkcs11: token not initialized")

	// ErrAlreadyInitialized is returned when attempting to initialize an already initialized token.
	ErrAlreadyInitialized = errors.New("pkcs11: token already initialized")

	// ErrContextNotFound is returned when a context is not found in the cache.
	ErrContextNotFound = errors.New("pkcs11: context not found in cache")

	// ErrInvalidConfig is returned when the configuration is invalid.
	ErrInvalidConfig = errors.New("pkcs11: invalid configuration")

	// ErrLibraryNotFound is returned when the PKCS#11 library cannot be found.
	ErrLibraryNotFound = errors.New("pkcs11: library not found")

	// ErrTokenNotFound is returned when the specified token cannot be found.
	ErrTokenNotFound = errors.New("pkcs11: token not found")

	// ErrInvalidKeyAttributes is returned when key attributes are nil or invalid.
	ErrInvalidKeyAttributes = errors.New("pkcs11: invalid key attributes")

	// ErrInvalidPeerPublicKey is returned when the peer's public key is invalid or empty.
	ErrInvalidPeerPublicKey = errors.New("pkcs11: invalid peer public key")

	// ErrInvalidKDFParams is returned when KDF parameters are nil or invalid.
	ErrInvalidKDFParams = errors.New("pkcs11: invalid KDF parameters")

	// ErrECDHNotSupported is returned when ECDH is not supported by the token.
	ErrECDHNotSupported = errors.New("pkcs11: ECDH not supported by token")

	// ErrCurveMismatch is returned when the private and peer public keys use different curves.
	ErrCurveMismatch = errors.New("pkcs11: curve mismatch between private and peer public keys")

	// ErrSessionPoolClosed is returned when an operation is attempted on a closed session pool.
	ErrSessionPoolClosed = errors.New("pkcs11: session pool is closed")

	// ErrSessionPoolNilContext is returned when a nil PKCS#11 context is passed to the pool.
	ErrSessionPoolNilContext = errors.New("pkcs11: session pool requires non-nil PKCS#11 context")

	// ErrSessionPoolOpen is returned when the pool fails to open sessions.
	ErrSessionPoolOpen = errors.New("pkcs11: failed to open session pool sessions")

	// ErrSessionPoolLogin is returned when the pool fails to log in.
	ErrSessionPoolLogin = errors.New("pkcs11: session pool login failed")

	// ErrSessionPoolFailed is returned by every checkout on a pool that has
	// entered its terminal failed state: it lost a session to a panicking
	// callback and could not open a replacement, so it can no longer guarantee
	// the capacity its callers were sized against. A failed pool serves nothing
	// and blocks nobody -- it reports the failure and the caller rebuilds it.
	//
	// This is the owner's ErrPoolFailed (ruling 2026-08-23 on #107), named to
	// this package's existing ErrSessionPool* family.
	ErrSessionPoolFailed = errors.New("pkcs11: session pool has failed and cannot serve sessions")

	// ErrSOPINRequired is returned when an operation requires the Security
	// Officer PIN (e.g., key generation or object deletion on YubiKey PIV)
	// but no SO PIN was supplied. This surfaces the underlying PKCS#11
	// CKR_USER_TYPE_INVALID error with actionable context for the caller.
	ErrSOPINRequired = errors.New("pkcs11: SO PIN required for this operation on YubiKey PIV (provide management key)")

	// ErrDerivedSecretNotDestroyed is returned, joined with the underlying
	// C_DestroyObject failure, when the session object holding an ECDH
	// derived shared secret could not be destroyed. It is folded into
	// deriveECDH's return so the failure is reported rather than left for
	// the object to linger, unnoticed, for the life of the session.
	ErrDerivedSecretNotDestroyed = errors.New("pkcs11: derived shared secret object could not be destroyed")
)

// isCKR reports whether err is, or wraps, a pkcs11.Error carrying the given
// Cryptoki return code (CKR_*). Call sites use this instead of comparing err
// to a pkcs11.Error value with == so a wrapped Cryptoki error (e.g. via
// errors.Join or %w) still classifies correctly.
func isCKR(err error, code uint) bool {
	var ckErr pkcs11.Error
	return errors.As(err, &ckErr) && ckErr == pkcs11.Error(code)
}

// ctxSignInit is C_SignInit on the pool's context; tests replace it to
// simulate a token that refuses a mechanism.
var ctxSignInit = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, mech []*pkcs11.Mechanism, key pkcs11.ObjectHandle) error {
	return ctx.SignInit(session, mech, key)
}

// ctxGenerateKey is C_GenerateKey; tests replace it to simulate a token that
// fails to generate a secret key.
var ctxGenerateKey = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, mech []*pkcs11.Mechanism, template []*pkcs11.Attribute) (pkcs11.ObjectHandle, error) {
	return ctx.GenerateKey(session, mech, template)
}

// ctxGenerateQuantumKeyPair is C_GenerateKeyPair for a post-quantum key; tests
// replace it, since SoftHSM has no such mechanism.
var ctxGenerateQuantumKeyPair = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, mech []*pkcs11.Mechanism, public, private []*pkcs11.Attribute) (pkcs11.ObjectHandle, pkcs11.ObjectHandle, error) {
	return ctx.GenerateKeyPair(session, mech, public, private)
}

// ctxReadPublicValue is C_GetAttributeValue for the CKA_VALUE of a post-quantum
// public key; tests replace it to give a classical key such a value.
var ctxReadPublicValue = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, object pkcs11.ObjectHandle) ([]*pkcs11.Attribute, error) {
	return ctx.GetAttributeValue(session, object, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil)})
}

// ctxDestroyObject is C_DestroyObject on a secret key that is rotated and on a
// key pair whose generation failed; tests replace it to simulate a token that fails to destroy a key, or only says it
// did.
var ctxDestroyObject = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, object pkcs11.ObjectHandle) error {
	return ctx.DestroyObject(session, object)
}

// ctxSetAttributeValue is C_SetAttributeValue on a secret key that is rotated;
// tests replace it to simulate a token that does not rename a key.
var ctxSetAttributeValue = func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, object pkcs11.ObjectHandle, attrs []*pkcs11.Attribute) error {
	return ctx.SetAttributeValue(session, object, attrs)
}

// signInitError wraps a C_SignInit failure. A token that does not support
// the requested mechanism (CKR_MECHANISM_INVALID) has refused the signature
// algorithm, not failed to sign, so that result also matches
// backend.ErrInvalidAlgorithm; the Cryptoki result stays reachable.
func signInitError(msg string, err error) error {
	wrapped := &errs.Wrapped{Msg: msg, Err: err}
	if isCKR(err, pkcs11.CKR_MECHANISM_INVALID) {
		return &errs.Joined{Lead: wrapped, Cause: backend.ErrInvalidAlgorithm}
	}
	return wrapped
}
