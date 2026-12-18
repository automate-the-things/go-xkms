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
	"slices"
	"sync"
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

// heldIssuanceLocks marks a context whose caller already holds its
// issuance locks, so the steps it calls (CreateCSR, the publish step of CSR
// signing) do not acquire them again.
type heldIssuanceLocks struct{}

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
// release function. When ctx is already marked, the caller holds its locks
// for an enclosing operation: nothing is acquired, so an operation never
// waits on a lock it holds itself.
func (l *issuanceLocks) lock(ctx context.Context, keys ...string) (context.Context, func()) {
	if ctx.Value(heldIssuanceLocks{}) != nil {
		return ctx, func() {}
	}
	keys = slices.DeleteFunc(slices.Clone(keys), func(k string) bool { return k == "" })
	slices.Sort(keys)
	keys = slices.Compact(keys)

	held := make([]*issuanceLock, 0, len(keys))
	for _, k := range keys {
		l.mu.Lock()
		if l.locks == nil {
			l.locks = make(map[string]*issuanceLock)
		}
		entry := l.locks[k]
		if entry == nil {
			entry = &issuanceLock{}
			l.locks[k] = entry
		}
		entry.refs++
		l.mu.Unlock()

		entry.mu.Lock()
		held = append(held, entry)
	}

	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i].mu.Unlock()
			l.mu.Lock()
			held[i].refs--
			if held[i].refs == 0 {
				delete(l.locks, keys[i])
			}
			l.mu.Unlock()
		}
	}
	return context.WithValue(ctx, heldIssuanceLocks{}, true), release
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
