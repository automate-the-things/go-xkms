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

// Package pintpm2 provides the TPM 2.0 PINBackend implementation for the
// qrdb/pkg/pin contract. PIN verification is delegated to a TPM
// PlatformSRK's password auth (with native dictionary-attack protection);
// the FIDO2 PIN hash (CTAP2: SHA-256(PIN)[:16]) is cached in mlock'd,
// guard-paged memory between operations.
//
// Higher layers compose this backend into a qrdb server via
// qrdbserver.WithPINBackend. The canonical PINBackend interface lives in
// go-qrdb/pkg/pin; pintpm2 is one of the hardware implementations.
package pintpm2

import (
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/jeremyhahn/go-enclave"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// Compile-time interface conformance against the canonical qrdb contract.
var (
	_ qrdbsdk.PINBackend        = (*TPM2Backend)(nil)
	_ qrdbsdk.FIDO2HashVerifier = (*TPM2Backend)(nil)
)

// minPINLength is the minimum allowed PIN length, mirroring qrdb's
// software backend so the policy is uniform across backends.
const minPINLength = 6

// TPM2Backend implements qrdb/pkg/qrdbsdk.PINBackend using TPM 2.0 PlatformSRK
// password auth for user PIN verification. The user PIN IS the
// PlatformSRK's auth value; all verification is delegated to the
// PlatformAuthProvider.
//
// SO PIN is not stored in the TPM backend — the TPM platform key store
// model does not use a separate SO PIN, so all SO PIN methods return
// qrdbsdk.ErrPINNotSet.
//
// FIDO2 PIN hash verification is supported by caching SHA-256(PIN)[:16]
// in a go-enclave ByteAccess enclave (mlock'd, guard-paged memory), admitted
// through enclave.ProcessAllocator, when the user PIN is set, verified, or
// changed.
//
// Every confirmation this backend holds is bound to the provider's
// credential generation (PlatformAuthProvider.CredentialGeneration): a PIN
// change made through any backend over the same provider, or a rebind of the
// provider onto another TPM, advances it, and a hash or a "PIN set" state
// confirmed at an earlier generation is no longer honoured.
type TPM2Backend struct {
	platformStore PlatformAuthProvider
	// mu serialises the publication of a confirmed PIN (its FIDO2 hash and
	// the "set" state), so a verification that confirmed a PIN before a
	// change cannot publish it over the change's.
	mu         sync.Mutex
	userPINSet atomic.Bool
	// pinSetGen is the credential generation userPINSet was confirmed at.
	pinSetGen    atomic.Uint64
	fido2Enclave atomic.Pointer[fido2Hash]
}

// fido2Hash is the cached FIDO2 PIN hash: a locked-memory enclave behind the
// atomic pointer, which cannot hold the enclave.ByteAccess interface itself,
// and the credential generation the PIN was confirmed at.
type fido2Hash struct {
	enclave.ByteAccess
	gen uint64
}

// NewTPM2Backend creates a new TPM2Backend that delegates PIN verification
// to the PlatformAuthProvider.
//
// The user PIN is reported as set only when the PlatformSRK is provisioned
// AND its auth value is in a known-good state (IsAuthReady). A provisioned
// SRK on its own proves nothing about the auth value: an SRK left behind by
// a prior TPM owner is readable while its auth is unknown, so reporting a
// PIN as set from IsProvisioned alone makes the backend claim a credential
// it has never seen and cannot verify. Verification itself remains available
// whenever the SRK is provisioned; a successful SetUserPIN or VerifyUserPIN
// confirms the auth value and flips the reported state.
func NewTPM2Backend(platformStore PlatformAuthProvider) *TPM2Backend {
	b := &TPM2Backend{platformStore: platformStore}
	gen := platformStore.CredentialGeneration()
	if platformStore.IsProvisioned() && platformStore.IsAuthReady() {
		b.markPINSet(gen)
	}
	return b
}

// Strategy returns qrdbsdk.PINStrategyTPM2.
func (b *TPM2Backend) Strategy() qrdbsdk.PINStrategyID { return qrdbsdk.PINStrategyTPM2 }

// SetSOPIN is not supported for the TPM2 backend.
func (b *TPM2Backend) SetSOPIN(_, _ string) error { return qrdbsdk.ErrPINNotSet }

// SetUserPIN sets the user PIN by verifying it against the PlatformSRK's
// existing auth value. The soPIN parameter is ignored because the TPM2
// backend does not use SO PINs; the first parameter exists to satisfy
// the PINBackend interface.
//
// On success the FIDO2 hash is cached in a MemoryEnclave. If that cache
// cannot be allocated the PIN is still recorded as set -- the TPM confirmed
// it -- and ErrFIDO2HashCacheFailed is returned so the caller learns that
// FIDO2 hash verification is unavailable.
func (b *TPM2Backend) SetUserPIN(_ string, newUserPIN string) error {
	if err := validatePINLength(newUserPIN); err != nil {
		return err
	}
	gen := b.platformStore.CredentialGeneration()
	if err := b.platformStore.VerifyAuth(newUserPIN); err != nil {
		if isAuthError(err) {
			return qrdbsdk.ErrPINInvalid
		}
		return err
	}
	return b.publishVerified(newUserPIN, gen)
}

// ChangeSOPIN is not supported for the TPM2 backend.
func (b *TPM2Backend) ChangeSOPIN(_, _ string) error { return qrdbsdk.ErrPINNotSet }

// ChangeUserPIN changes the user PIN via the PlatformAuthProvider's
// ChangeAuth. On success the FIDO2 hash is updated; if the new hash cannot
// be cached the change still stands, the old hash is discarded, and
// ErrFIDO2HashCacheFailed is returned.
func (b *TPM2Backend) ChangeUserPIN(currentUserPIN, newUserPIN string) error {
	if err := validatePINLength(newUserPIN); err != nil {
		return err
	}
	if provisioned, err := b.platformStore.Provisioned(); err != nil {
		return err
	} else if !provisioned {
		return qrdbsdk.ErrPINNotSet
	}
	// A successful ChangeAuth advances the generation by exactly one; the
	// new PIN is published at that generation only if nothing else moved the
	// credential in between.
	gen := b.platformStore.CredentialGeneration()
	if err := b.platformStore.ChangeAuth(currentUserPIN, newUserPIN); err != nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		// A change can fail after the SRK has already been evicted, which
		// leaves what it holds unknown; the provider reports that by
		// dropping its readiness. Re-read it rather than keeping a cached
		// "set" that the provider no longer stands behind, and drop the
		// cached FIDO2 hash with it: VerifyFIDO2Hash is consulted directly
		// by callers that never see UserPINSet, so leaving the old digest
		// behind would keep accepting a PIN this backend can no longer
		// vouch for.
		ready := b.platformStore.IsAuthReady()
		b.userPINSet.Store(ready)
		if !ready {
			if dropErr := b.dropFIDO2Hash(); dropErr != nil {
				err = errors.Join(err, dropErr)
			}
		}
		if isAuthError(err) {
			return b.buildAuthFailureError()
		}
		return err
	}
	// ChangeAuth proved the current auth value and installed the new one, so
	// the credential is now known either way. A cache failure from here on
	// comes after the PIN moved, so it is marked as a committed change.
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.platformStore.CredentialGeneration() != gen+1 {
		// Another change, or a rebind onto another TPM, moved the credential
		// after this one: the new PIN is not known to be the current one, so
		// its hash is not published. The cached hash is from an older
		// generation, which VerifyFIDO2Hash no longer honours; it is dropped.
		return b.dropFIDO2Hash()
	}
	b.markPINSet(gen + 1)
	if err := b.cacheFIDO2Hash([]byte(newUserPIN), gen+1); err != nil {
		return &PINChangeCommittedError{Err: err}
	}
	return nil
}

// VerifySOPIN is not supported for the TPM2 backend.
func (b *TPM2Backend) VerifySOPIN(_ string) error { return qrdbsdk.ErrPINNotSet }

// VerifyUserPIN verifies the user PIN against the PlatformSRK's auth value.
// On success the FIDO2 hash is lazily cached if not already present; a PIN
// the TPM accepted whose hash cannot be cached returns
// ErrFIDO2HashCacheFailed.
// On failure the DA lockout status is queried and surfaced via
// qrdbsdk.PINTPMLockedError or qrdbsdk.PINInvalidWithStatusError.
func (b *TPM2Backend) VerifyUserPIN(p string) error {
	// An SRK whose handle cannot be read is a fault, not an unset PIN.
	if provisioned, err := b.platformStore.Provisioned(); err != nil {
		return err
	} else if !provisioned {
		return qrdbsdk.ErrPINNotSet
	}
	gen := b.platformStore.CredentialGeneration()
	if err := b.platformStore.VerifyAuth(p); err != nil {
		if isAuthError(err) {
			return b.buildAuthFailureError()
		}
		return err
	}
	return b.publishVerified(p, gen)
}

// publishVerified records p, which the provider accepted at credential
// generation gen, as the confirmed PIN: UserPINSet reports it set and its
// FIDO2 hash is cached at gen. When the generation moved while p was being
// verified (a PIN change or a rebind onto another TPM), p was the credential
// when the TPM checked it but may no longer be, and nothing is published: a
// stale hash published over the change's would keep accepting the revoked
// PIN and reject the new one.
func (b *TPM2Backend) publishVerified(p string, gen uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.platformStore.CredentialGeneration() != gen {
		return nil
	}
	b.markPINSet(gen)
	// A live cached hash is kept only when it is this PIN's at this
	// generation: it may hold the hash of a PIN another SRK accepted (a TPM
	// reopened onto a different device), and keeping that would let
	// VerifyFIDO2Hash accept it.
	if b.cachedHashIs(p, gen) {
		return nil
	}
	return b.cacheFIDO2Hash([]byte(p), gen)
}

// markPINSet records that the PIN was confirmed at credential generation gen.
func (b *TPM2Backend) markPINSet(gen uint64) {
	b.pinSetGen.Store(gen)
	b.userPINSet.Store(true)
}

// cachedHashIs reports whether the cached FIDO2 hash is the hash of p cached
// at credential generation gen.
func (b *TPM2Backend) cachedHashIs(p string, gen uint64) bool {
	enc := b.fido2Enclave.Load()
	if enc == nil || enc.gen != gen {
		return false
	}
	digest := sha256.Sum256([]byte(p))
	defer enclave.Wipe(digest[:])
	match, err := enc.EqualTo(digest[:qrdbsdk.FIDO2PINHashSize])
	return err == nil && match
}

// IsInitialized returns true when the TPM is provisioned with a
// PlatformSRK.
func (b *TPM2Backend) IsInitialized() bool { return b.platformStore.IsProvisioned() }

// SOPINSet returns false. The TPM2 backend does not use SO PINs.
func (b *TPM2Backend) SOPINSet() bool { return false }

// UserPINSet reports whether the PlatformSRK's auth value is known to be
// the user PIN — either confirmed by a successful SetUserPIN/VerifyUserPIN
// in this process, or reported auth-ready by the provider at construction.
// It is deliberately NOT derived from SRK presence alone. A confirmation from
// an earlier credential generation stands only while the provider still
// reports its auth ready: after a rebind onto another TPM it does not.
func (b *TPM2Backend) UserPINSet() bool {
	if !b.userPINSet.Load() {
		return false
	}
	return b.pinSetGen.Load() == b.platformStore.CredentialGeneration() || b.platformStore.IsAuthReady()
}

// GetLockoutStatus returns the TPM dictionary-attack protection state
// via the PlatformAuthProvider, or nil when the info cannot be read.
func (b *TPM2Backend) GetLockoutStatus() *qrdbsdk.PINLockoutStatus {
	failedAttempts, maxFail, _, recovery, err := b.platformStore.GetLockoutInfo()
	if err != nil {
		return nil
	}
	return &qrdbsdk.PINLockoutStatus{
		FailedAttempts:  failedAttempts,
		MaxAttempts:     maxFail,
		IsLocked:        maxFail > 0 && failedAttempts >= maxFail,
		RecoverySeconds: recovery,
	}
}

// ResetLockout resets the TPM DA lockout counter.
func (b *TPM2Backend) ResetLockout(lockoutAuth string) error {
	return b.platformStore.DictionaryAttackLockoutReset([]byte(lockoutAuth))
}

// VerifyFIDO2Hash compares the supplied CTAP2 PIN hash against the cached
// MemoryEnclave using constant-time comparison. It fails closed: a nil or
// destroyed enclave (enclave.ErrEnclaveDestroyed) reports false.
func (b *TPM2Backend) VerifyFIDO2Hash(hash []byte) bool {
	if len(hash) != qrdbsdk.FIDO2PINHashSize {
		return false
	}
	enc := b.fido2Enclave.Load()
	// A hash cached at an earlier credential generation is a PIN the
	// provider no longer stands behind: changed through another backend, or
	// confirmed against a TPM the provider has since been rebound away from.
	if enc == nil || enc.gen != b.platformStore.CredentialGeneration() {
		return false
	}
	match, err := enc.EqualTo(hash)
	if err != nil {
		return false
	}
	return match
}

// Close destroys the MemoryEnclave holding the FIDO2 hash. Safe to call
// multiple times. It returns ErrFIDO2HashDestroyFailed when the enclave
// cannot be wiped.
func (b *TPM2Backend) Close() error {
	if enc := b.fido2Enclave.Load(); enc != nil {
		return destroyFIDO2Enclave(enc)
	}
	return nil
}

// destroyFIDO2Enclave wipes enc, reporting a failure as
// ErrFIDO2HashDestroyFailed.
func destroyFIDO2Enclave(enc enclave.ByteAccess) error {
	if err := enc.Destroy(); err != nil {
		return &errs.Joined{Lead: ErrFIDO2HashDestroyFailed, Cause: err}
	}
	return nil
}

// buildAuthFailureError queries TPM DA lockout state and returns the
// appropriate typed error: qrdbsdk.PINTPMLockedError when the TPM is locked,
// qrdbsdk.PINInvalidWithStatusError when it is not. Falls back to
// qrdbsdk.ErrPINInvalid when the lockout info cannot be retrieved.
func (b *TPM2Backend) buildAuthFailureError() error {
	failedAttempts, maxFail, _, recovery, err := b.platformStore.GetLockoutInfo()
	if err != nil {
		return qrdbsdk.ErrPINInvalid
	}
	status := &qrdbsdk.PINLockoutStatus{
		FailedAttempts:  failedAttempts,
		MaxAttempts:     maxFail,
		IsLocked:        maxFail > 0 && failedAttempts >= maxFail,
		RecoverySeconds: recovery,
	}
	if status.IsLocked {
		return &qrdbsdk.PINTPMLockedError{Status: status}
	}
	return &qrdbsdk.PINInvalidWithStatusError{Status: status}
}

// cacheFIDO2Hash computes SHA-256(pinBytes)[:16] and stores it in a
// MemoryEnclave admitted through the process allocator; the prior enclave is
// destroyed. The hash is bound to credential generation gen. Allocator.New takes ownership of the slice handed to it and
// wipes it before returning on every path, so the remainder of digest
// (bytes 16:32, never handed to the enclave) is wiped separately to leave
// nothing of the digest on the heap.
//
// On failure the prior enclave is destroyed as well: it holds the hash of
// whatever PIN was cached before, which after a ChangeUserPIN is a PIN the
// TPM no longer accepts, so keeping it would let VerifyFIDO2Hash accept a
// stale credential.
func (b *TPM2Backend) cacheFIDO2Hash(pinBytes []byte, gen uint64) error {
	digest := sha256.Sum256(pinBytes)
	alloc, err := enclave.ProcessAllocator()
	if err != nil {
		enclave.Wipe(digest[:])
		return b.failFIDO2HashCache(err)
	}
	enc, err := alloc.New(digest[:qrdbsdk.FIDO2PINHashSize])
	enclave.Wipe(digest[:])
	if err != nil {
		return b.failFIDO2HashCache(err)
	}
	if old := b.fido2Enclave.Swap(&fido2Hash{ByteAccess: enc, gen: gen}); old != nil {
		return destroyFIDO2Enclave(old)
	}
	return nil
}

// failFIDO2HashCache discards the cached hash and reports cause as
// ErrFIDO2HashCacheFailed, joined with any failure to wipe the discarded hash.
func (b *TPM2Backend) failFIDO2HashCache(cause error) error {
	if dropErr := b.dropFIDO2Hash(); dropErr != nil {
		cause = errors.Join(cause, dropErr)
	}
	return &errs.Joined{Lead: ErrFIDO2HashCacheFailed, Cause: cause}
}

// dropFIDO2Hash destroys the cached FIDO2 hash, if any, so VerifyFIDO2Hash
// reports false until a new hash is cached.
func (b *TPM2Backend) dropFIDO2Hash() error {
	if enc := b.fido2Enclave.Swap(nil); enc != nil {
		return destroyFIDO2Enclave(enc)
	}
	return nil
}

// validatePINLength enforces the uniform 6-character minimum across all
// backends. Returns qrdbsdk.ErrPINTooShort when below the threshold.
func validatePINLength(p string) error {
	if len(p) < minPINLength {
		return qrdbsdk.ErrPINTooShort
	}
	return nil
}
