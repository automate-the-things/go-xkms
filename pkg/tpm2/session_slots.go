package tpm2

import (
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// operationLock lets one session-holding operation run at a time on a TPM.
//
// A TPM guarantees room for three loaded sessions (TPM_PT_HR_LOADED_MIN), and
// one operation can need all three: a policy session for the object, an HMAC
// session for the hierarchy or the NV index it proves, and a session that
// encrypts a parameter. Two operations at once therefore run out of slots on
// a TPM without a resource manager, and the TPM answers the command that asks
// for one more with TPM_RC_SESSION_MEMORY. Transient objects run out the same
// way (TPM_RC_OBJECT_MEMORY).
//
// A lock around each command does not help, because the sessions stay loaded
// between the commands of an operation. The lock covers the operation.
//
// The rules that keep it from waiting on itself:
//
//   - An exported operation takes it once, or once per phase when it is made
//     of other exported operations, and holds no session between phases.
//   - A helper never takes it. A body that runs under the caller's lock and
//     has an exported counterpart that takes the lock is named ...Locked.
//   - Anything that itself needs this TPM -- a PlatformPassword unseals its
//     bytes through it -- is resolved before the lock is taken.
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
// then reserves the session slots. It returns the attributes the operation
// runs with (see resolveSealAuth) and the function that ends the operation:
// it hands the attributes the operation filled in back to keyAttrs, frees the
// slots and wipes the resolved passwords. On an error nothing is reserved.
func (tpm *TPM2) lockForKey(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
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
