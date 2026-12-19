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
// The lock is process-local. The zero value is ready to use.
type issuanceLocks struct {
	mu    sync.Mutex
	locks map[string]*issuanceLock
}

// issuanceLock is one keyed lock and the number of goroutines holding or
// waiting on it; the entry is dropped when that count reaches zero.
type issuanceLock struct {
	mu   sync.Mutex
	refs int
}

// heldIssuanceLocks is the context key of the sorted lock keys the caller
// already holds, so the steps it calls (CreateCSR, the publish step of CSR
// signing) acquire only the locks it does not hold yet: the name a profile
// rewrote the subject to, for one.
type heldIssuanceLocks struct{}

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
// which lock returns errIssuanceLockBusy holding nothing new.
func (l *issuanceLocks) lock(ctx context.Context, keys ...string) (context.Context, func(), error) {
	held, _ := ctx.Value(heldIssuanceLocks{}).([]string)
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
			acquired[i].mu.Unlock()
			l.unref(keys[i], acquired[i])
		}
	}
	for _, k := range keys {
		entry := l.ref(k)
		if k > highest {
			entry.mu.Lock()
		} else if !waitIssuanceLock(ctx, entry) {
			l.unref(k, entry)
			release()
			return ctx, func() {}, errIssuanceLockBusy
		}
		acquired = append(acquired, entry)
	}

	all := slices.Concat(held, keys)
	slices.Sort(all)
	return context.WithValue(ctx, heldIssuanceLocks{}, all), release, nil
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
		entry = &issuanceLock{}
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
		if entry.mu.TryLock() {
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
