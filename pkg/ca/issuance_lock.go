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

package ca

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"time"
)

// issuanceLocks serialises the steps that acquire a key or publish a
// certificate under a name (issuance, CSR signing, import) with the
// revocation cleanup that deletes a key or certificate under the same name.
// Each lock is keyed by a string: nameLockKey for the certificate-store name
// (certstore.CertificateKey) and keyLockKey for the keystore key identity.
// Locks are held for the whole operation, so a cleanup never sees a state
// in which an issuance holds a key but has not yet published or recorded
// the certificate that uses it.
//
// The lock is process-local: every CA in the process over the same
// certificate and revocation stores uses one issuanceLocks (see
// issuanceGuard). The zero value is ready to use.
type issuanceLocks struct {
	mu    sync.Mutex
	locks map[string]*issuanceLock
}

// issuanceLock is one keyed lock and the number of goroutines holding or
// waiting on it; the entry is dropped when that count reaches zero. The lock
// is held while held carries a token, so a wait for it can also end with
// the waiter's context.
type issuanceLock struct {
	held chan struct{}
	refs int
}

// acquire takes the lock, waiting until it is free or ctx ends; it reports
// whether the lock is held.
func (e *issuanceLock) acquire(ctx context.Context) bool {
	select {
	case e.held <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// tryAcquire takes the lock if it is free and reports whether it did.
func (e *issuanceLock) tryAcquire() bool {
	select {
	case e.held <- struct{}{}:
		return true
	default:
		return false
	}
}

// release frees the lock.
func (e *issuanceLock) release() {
	<-e.held
}

// heldIssuanceLocks is the context key of the sorted lock keys the caller
// already holds, so the steps it calls (CreateCSR, the publish step of CSR
// signing) acquire only the locks it does not hold yet: the name a profile
// rewrote the subject to, for one. The key names its guard, so locks held
// in one guard never stand for locks of another.
type heldIssuanceLocks struct{ guard *issuanceLocks }

// issuanceNestedLockWait bounds the wait of an operation that holds
// issuance locks for a further lock that sorts before one it holds. Such a
// lock is out of the fixed order, so it is tried rather than waited on: two
// operations that each hold the lock the other wants then cannot wait on
// each other for ever.
const issuanceNestedLockWait = 10 * time.Second

// issuanceNestedLockPoll is how often an out-of-order lock is tried.
const issuanceNestedLockPoll = 5 * time.Millisecond

// errIssuanceLockBusy is returned when an out-of-order issuance lock stays
// held by another operation past issuanceNestedLockWait.
var errIssuanceLockBusy = errors.New("ca: another issuance or revocation holds the certificate name")

// nameLockKey is the lock key of the certificate-store name name.
func nameLockKey(name string) string {
	if name == "" {
		return ""
	}
	return "name\x00" + name
}

// keyLockKey is the lock key of the keystore key whose attributes carry the
// common name keyCN. Keys are identified by their common name alone, a
// coarser identity than the keystore's own key ID: two keys that differ only
// in store type or algorithm share a lock, which only serialises more.
func keyLockKey(keyCN string) string {
	if keyCN == "" {
		return ""
	}
	return "key\x00" + keyCN
}

// lock acquires the locks named by keys (empty keys are ignored) in a fixed
// order and returns a context marked as holding them together with the
// release function. Keys ctx already holds, for an enclosing operation, are
// not acquired again, so an operation never waits on a lock it holds
// itself; the release function releases only the locks this call took. A
// further lock that sorts after every held one is waited on; one that sorts
// before a held lock is tried for at most issuanceNestedLockWait, after
// which lock returns errIssuanceLockBusy holding nothing new. Every wait
// ends with ctx: a context that has ended, before or during the wait, makes
// lock return its error holding nothing new, so a canceled operation never
// starts the work the locks protect.
func (l *issuanceLocks) lock(ctx context.Context, keys ...string) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return ctx, func() {}, err
	}
	held, _ := ctx.Value(heldIssuanceLocks{guard: l}).([]string)
	keys = slices.DeleteFunc(slices.Clone(keys), func(k string) bool {
		return k == "" || slices.Contains(held, k)
	})
	slices.Sort(keys)
	keys = slices.Compact(keys)
	if len(keys) == 0 {
		return ctx, func() {}, nil
	}

	highest := ""
	if len(held) > 0 {
		highest = held[len(held)-1]
	}
	acquired := make([]*issuanceLock, 0, len(keys))
	release := func() {
		for i := len(acquired) - 1; i >= 0; i-- {
			acquired[i].release()
			l.unref(keys[i], acquired[i])
		}
	}
	for _, k := range keys {
		entry := l.ref(k)
		var ok bool
		if k > highest {
			ok = entry.acquire(ctx)
		} else {
			ok = waitIssuanceLock(ctx, entry)
		}
		if !ok {
			l.unref(k, entry)
			release()
			if err := ctx.Err(); err != nil {
				return ctx, func() {}, err
			}
			return ctx, func() {}, errIssuanceLockBusy
		}
		acquired = append(acquired, entry)
	}
	if err := ctx.Err(); err != nil {
		release()
		return ctx, func() {}, err
	}

	all := slices.Concat(held, keys)
	slices.Sort(all)
	return context.WithValue(ctx, heldIssuanceLocks{guard: l}, all), release, nil
}

// ref returns the lock entry of k, creating it, and counts one more holder
// or waiter on it.
func (l *issuanceLocks) ref(k string) *issuanceLock {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.locks == nil {
		l.locks = make(map[string]*issuanceLock)
	}
	entry := l.locks[k]
	if entry == nil {
		entry = &issuanceLock{held: make(chan struct{}, 1)}
		l.locks[k] = entry
	}
	entry.refs++
	return entry
}

// unref counts one holder or waiter of k's entry less, dropping the entry
// when none is left.
func (l *issuanceLocks) unref(k string, entry *issuanceLock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry.refs--
	if entry.refs == 0 {
		delete(l.locks, k)
	}
}

// waitIssuanceLock takes entry's lock, trying until it is free, ctx ends
// or issuanceNestedLockWait passes. It reports whether the lock is held.
func waitIssuanceLock(ctx context.Context, entry *issuanceLock) bool {
	deadline := time.NewTimer(issuanceNestedLockWait)
	defer deadline.Stop()
	tick := time.NewTicker(issuanceNestedLockPoll)
	defer tick.Stop()
	for {
		if entry.tryAcquire() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-tick.C:
		}
	}
}

// issuanceKeyCN is the common name of the keystore key an issuance from
// request acquires: the one getOrGenerateKey uses. It is empty when the
// caller supplies its own signer, so the CA acquires no key.
func issuanceKeyCN(request *CertificateRequest) string {
	if request.Signer != nil {
		return ""
	}
	if request.KeyAttributes != nil && request.KeyAttributes.CN != "" {
		return request.KeyAttributes.CN
	}
	return request.Subject.CommonName
}

// issuanceStores identifies a certificate store and revocation store pair by
// the addresses of the values behind them.
type issuanceStores struct {
	certStore, revocationStore uintptr
}

// sharedIssuanceGuard is one pair's issuanceLocks and the number of CAs
// using it; the entry is dropped when the last of them is collected.
type sharedIssuanceGuard struct {
	locks *issuanceLocks
	users int
}

// issuanceGuards holds the issuanceLocks of every store pair a CA in the
// process uses.
var issuanceGuards = struct {
	mu     sync.Mutex
	guards map[issuanceStores]*sharedIssuanceGuard
}{guards: make(map[issuanceStores]*sharedIssuanceGuard)}

// issuanceGuard returns the issuance locks of ca's certificate and
// revocation stores, the same locks for every CA in the process over the
// same pair. A CA whose stores cannot be identified by address, or that has
// neither store, gets locks of its own.
func (ca *CA) issuanceGuard() *issuanceLocks {
	ca.issueLocksOnce.Do(func() {
		certID, certOK := storeIdentity(ca.certStore)
		revocationID, revocationOK := storeIdentity(ca.revocationStore)
		if !certOK || !revocationOK || (certID == 0 && revocationID == 0) {
			ca.issueLocks = &issuanceLocks{}
			return
		}
		key := issuanceStores{certStore: certID, revocationStore: revocationID}
		issuanceGuards.mu.Lock()
		shared := issuanceGuards.guards[key]
		if shared == nil {
			shared = &sharedIssuanceGuard{locks: &issuanceLocks{}}
			issuanceGuards.guards[key] = shared
		}
		shared.users++
		issuanceGuards.mu.Unlock()
		ca.issueLocks = shared.locks
		runtime.AddCleanup(ca, releaseIssuanceGuard, key)
	})
	return ca.issueLocks
}

// releaseIssuanceGuard counts one CA using key's locks less, dropping the
// entry when none is left.
func releaseIssuanceGuard(key issuanceStores) {
	issuanceGuards.mu.Lock()
	defer issuanceGuards.mu.Unlock()
	shared := issuanceGuards.guards[key]
	if shared == nil {
		return
	}
	shared.users--
	if shared.users == 0 {
		delete(issuanceGuards.guards, key)
	}
}

// storeIdentity is the address of the value behind store, 0 for a nil
// store. It reports false for a store that is not held by pointer, whose
// identity cannot be told from its address.
func storeIdentity(store any) (uintptr, bool) {
	if store == nil {
		return 0, true
	}
	v := reflect.ValueOf(store)
	if v.Kind() != reflect.Pointer {
		return 0, false
	}
	return v.Pointer(), true
}
