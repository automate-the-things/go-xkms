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

// Package boundkey carries what the CA asks of a key backend when it checks
// the key a certificate is bound to. The requests travel in the context, which
// every keystore wrapper hands on, so a backend that knows none of them
// behaves as it does for any other caller.
package boundkey

import (
	"bytes"
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

type exactKey struct{}

// WithExact returns a context that ties a listing to the keys it names.
// ListKeys marks each entry with the identity of the object it was read from
// (Mark), and Signer opens an entry by that identity (Identity) or refuses it.
func WithExact(ctx context.Context) context.Context {
	return context.WithValue(ctx, exactKey{}, true)
}

// Exact reports whether ctx comes from WithExact.
func Exact(ctx context.Context) bool {
	exact, _ := ctx.Value(exactKey{}).(bool)
	return exact
}

type currentKey struct{}

// WithCurrent returns a context that asks Signer for the key as its service
// holds it now: a backend that remembers which version of a key is current
// asks the service again instead of answering from what it remembers.
func WithCurrent(ctx context.Context) context.Context {
	return context.WithValue(ctx, currentKey{}, true)
}

// Current reports whether ctx comes from WithCurrent.
func Current(ctx context.Context) bool {
	current, _ := ctx.Value(currentKey{}).(bool)
	return current
}

// identity is a listed object's identity at its backend. It travels in
// KeyAttributes.SealData, which a listing leaves empty and a copy of the
// attributes keeps. Only this package can make one.
type identity struct {
	id []byte
}

// Bytes returns a copy of the identity.
func (i *identity) Bytes() []byte { return bytes.Clone(i.id) }

// Clear does nothing: an identity is not a secret.
func (i *identity) Clear() {}

// Mark records id as the identity of the object entry was read from.
func Mark(entry *types.KeyAttributes, id []byte) {
	entry.SealData = &identity{id: bytes.Clone(id)}
}

// Identity returns the identity Mark recorded in entry. It reports false for
// attributes that carry none, or an empty one, which names no object.
func Identity(entry *types.KeyAttributes) ([]byte, bool) {
	if entry == nil {
		return nil, false
	}
	marked, ok := entry.SealData.(*identity)
	if !ok || marked == nil || len(marked.id) == 0 {
		return nil, false
	}
	return marked.Bytes(), true
}
