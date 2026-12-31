package tpm2

import (
	"sync"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// operationLock lets one operation at a time hold sessions and transient
// objects on a TPM.
//
// A TPM guarantees room for three loaded sessions (TPM_PT_HR_LOADED_MIN), and
// one operation can need all three: a policy session for the object, an HMAC
// session for the hierarchy or the NV index it proves, and a session that
// encrypts a parameter. Two operations at once therefore run out of slots on
// a TPM without a resource manager, and the TPM answers the command that asks
// for one more with TPM_RC_SESSION_MEMORY. Transient objects have three slots
// too (TPM_PT_HR_TRANSIENT_MIN) and run out the same way
// (TPM_RC_OBJECT_MEMORY): a storage parent, the key under it and the key that
// salts a session fill them.
//
// A lock around each command does not help, because the sessions and objects
// stay loaded between the commands of an operation. The lock covers the
// operation.
//
// The rules that keep it from waiting on itself:
//
//   - An exported operation takes it once, or once per phase when it is made
//     of other exported operations, and holds no session between phases.
//   - A helper never takes it. A body that runs under the caller's lock and
//     has an exported counterpart that takes the lock is named ...Locked.
//   - Anything that itself needs this TPM -- a PlatformPassword unseals its
//     bytes through it -- is resolved before the lock is taken.
//   - An object an operation loads is flushed before the lock is freed. A
//     storage parent that is not persistent travels as its blobs, and each
//     operation loads it for itself (see unloadedParent).
type operationLock struct {
	mu sync.Mutex
}

// acquire waits for the lock and returns the function that frees it. Only
// the first call of that function has an effect, so an operation can free the
// lock early and still defer the release.
func (l *operationLock) acquire() func() {
	l.mu.Lock()
	return sync.OnceFunc(l.mu.Unlock)
}

// lockSessions reserves the TPM's session slots for one operation and returns
// the function that frees them:
//
//	defer tpm.lockSessions()()
//
// The caller has read every password the operation needs: a TPM-backed one
// takes the same lock (see lockForKey, which does this for a key).
func (tpm *TPM2) lockSessions() func() {
	return tpm.operations.acquire()
}

// lockForKey resolves the TPM-backed passwords of keyAttrs and of its parent,
// reserves the TPM's slots, and loads the parent when it is not in the TPM
// (see unloadedParent). It returns the attributes the operation runs with and
// the function that ends the operation: it flushes the parent, hands the
// attributes the operation filled in back to keyAttrs, frees the slots and
// wipes the resolved passwords. A panic in the flush hands nothing back, but
// the flush is tried once more, the slots are freed and the passwords wiped
// all the same. On an error nothing is reserved.
func (tpm *TPM2) lockForKey(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
	return tpm.lockResolved(keyAttrs, resolveSealAuth)
}

// lockForLoad is lockForKey for an operation that only loads the key. TPM2_Load
// proves the parent's password and never the key's own, so the key's is not
// resolved; with a session of the caller's the parent's is not used either.
func (tpm *TPM2) lockForLoad(keyAttrs *types.KeyAttributes, session *tpm2.Session) (*types.KeyAttributes, func(), error) {
	if session != nil {
		return tpm.lockResolved(keyAttrs, func(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
			return keyAttrs, func() {}, nil
		})
	}
	return tpm.lockResolved(keyAttrs, resolveParentAuth)
}

// lockResolved is lockForKey with resolve choosing the passwords the operation
// needs.
func (tpm *TPM2) lockResolved(
	keyAttrs *types.KeyAttributes,
	resolve func(*types.KeyAttributes) (*types.KeyAttributes, func(), error)) (*types.KeyAttributes, func(), error) {

	resolved, release, err := resolve(keyAttrs)
	if err != nil {
		return keyAttrs, func() {}, err
	}
	releaseParent, unlock := func() {}, func() {}
	// Until the caller holds the end function, a failure or a panic while the
	// parent is resolved or loaded frees the slots and wipes the passwords.
	handedOver := false
	defer func() {
		if !handedOver {
			unlock()
			releaseParent()
			release()
		}
	}()
	parent, wipeParent, err := unloadedParent(resolved)
	if err != nil {
		return keyAttrs, func() {}, err
	}
	releaseParent = wipeParent
	unlock = tpm.lockSessions()
	attrs, flushParent, err := tpm.loadParentLocked(resolved, parent)
	if err != nil {
		return keyAttrs, func() {}, err
	}
	handedOver = true
	return attrs, func() {
		// Deferred: a panic in the flush still frees the slots and wipes the
		// passwords. It skips the copy, so no outputs are handed back.
		defer release()
		defer releaseParent()
		defer unlock()
		flushParent()
		copySealOutputs(keyAttrs, attrs)
	}, nil
}

// lockForAuth is lockForKey for an operation that only proves passwords and
// never names the parent to the TPM: a parent that is not loaded stays so.
func (tpm *TPM2) lockForAuth(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
	attrs, release, err := resolveSealAuth(keyAttrs)
	if err != nil {
		return keyAttrs, func() {}, err
	}
	unlock := tpm.lockSessions()
	return attrs, func() {
		copySealOutputs(keyAttrs, attrs)
		unlock()
		release()
	}, nil
}

// unloadedParent returns the parent of keyAttrs when an operation must load it
// first, and nil when it is in the TPM already. Such a parent is a storage key
// whose TPMAttributes hold its blobs (BPublic and PrivateKeyBlob) and no
// Handle; it is loaded under its own parent, whose TPM-backed password is
// resolved here, before the operation lock is taken. The returned release
// wipes that password.
func unloadedParent(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
	if keyAttrs == nil || keyAttrs.Parent == nil {
		return nil, func() {}, nil
	}
	parent := keyAttrs.Parent
	if parent.Parent == nil || parent.TPMAttributes == nil ||
		parent.TPMAttributes.Handle != 0 || len(parent.TPMAttributes.PrivateKeyBlob) == 0 {
		return nil, func() {}, nil
	}
	return resolveParentAuth(parent)
}

// loadParentLocked loads the parent unloadedParent returned. It returns a copy
// of keyAttrs under the loaded parent, so that a handle valid for one
// operation never reaches attributes other operations share, and the function
// that flushes the parent. A nil parent leaves keyAttrs as it is. The caller
// holds the operation lock.
func (tpm *TPM2) loadParentLocked(keyAttrs, parent *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
	if parent == nil {
		return keyAttrs, func() {}, nil
	}
	blobs := parent.TPMAttributes
	loaded, err := tpm.loadKeyPairFromBlobsLocked(parent, nil, blobs.BPublic.Bytes(), blobs.PrivateKeyBlob)
	if err != nil {
		return keyAttrs, func() {}, &errs.Wrapped{Msg: "failed to load storage parent", Err: err}
	}
	parentTPM := *blobs
	parentTPM.Handle = loaded.ObjectHandle
	parentTPM.HandleType = tpm2.TPMHTTransient
	parentTPM.Name = loaded.Name
	loadedParent := *parent
	loadedParent.TPMAttributes = &parentTPM
	bound := *keyAttrs
	bound.Parent = &loadedParent
	return &bound, func() { tpm.flushParentLocked(loaded.ObjectHandle) }, nil
}

// flushParentLocked flushes a parent loadParentLocked loaded. When the flush
// panics, it is tried once more before the panic goes on to the caller: the
// transport may have panicked before the command reached the TPM, and nothing
// else would free the slot. A panic in the second try is dropped, so the
// caller sees the first one and its deferred unlock and wipes run.
//
// When the first command did reach the TPM, the second one is harmless. The
// caller still holds the operation lock, so no other operation has loaded an
// object that could have been given the freed handle. The TPM answers
// TPM_RC_HANDLE and changes nothing, and Flush logs that answer.
func (tpm *TPM2) flushParentLocked(handle tpm2.TPMHandle) {
	flushed := false
	defer func() {
		if flushed {
			return
		}
		// Recovers a panic of the second flush only: the first one began
		// outside this function and goes on once it returns.
		defer func() { _ = recover() }()
		tpm.Flush(handle)
	}()
	tpm.Flush(handle)
	flushed = true
}

// resolveOwnAuth is resolveSealAuth for an operation that proves only the
// key's own password: the parent's is left as it is, because the operation
// never reads it and must not fail when it is unavailable.
func resolveOwnAuth(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
	if keyAttrs == nil || keyAttrs.Parent == nil {
		return resolveSealAuth(keyAttrs)
	}
	own := *keyAttrs
	own.Parent = nil
	resolved, release, err := resolveSealAuth(&own)
	if err != nil {
		return keyAttrs, release, err
	}
	resolved.Parent = keyAttrs.Parent
	return resolved, release, nil
}

// resolveParentAuth is resolveSealAuth for an operation that proves only the
// parent's password: the key's own is left as it is, because the operation
// never reads it and must not fail when it is unavailable.
func resolveParentAuth(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
	if keyAttrs == nil || keyAttrs.Parent == nil {
		return keyAttrs, func() {}, nil
	}
	auth, err := resolvedPassword(keyAttrs.Parent.Password)
	if err != nil || auth == nil {
		return keyAttrs, func() {}, err
	}
	resolved := *keyAttrs
	parent := *keyAttrs.Parent
	parent.Password = auth
	resolved.Parent = &parent
	return &resolved, auth.Clear, nil
}

// resolveHierarchyAuth returns keyAttrs with a TPM-backed hierarchy auth
// replaced by its resolved bytes, for an operation that proves the hierarchy
// under the operation lock. The caller's attributes never change; the
// returned release wipes the bytes.
func resolveHierarchyAuth(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
	if keyAttrs == nil || keyAttrs.TPMAttributes == nil {
		return keyAttrs, func() {}, nil
	}
	auth, err := resolvedPassword(keyAttrs.TPMAttributes.HierarchyAuth)
	if err != nil || auth == nil {
		return keyAttrs, func() {}, err
	}
	resolved := *keyAttrs
	tpmAttrs := *keyAttrs.TPMAttributes
	tpmAttrs.HierarchyAuth = auth
	resolved.TPMAttributes = &tpmAttrs
	return &resolved, auth.Clear, nil
}
