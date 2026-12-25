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

// Package rootsnapshot hands the platform trust-root store's snapshot, the
// one read an attestation-key appraisal judges by, from the trust-root
// store to the appraisal and the composition that serves it. It is
// internal: the snapshot is no client operation, and the trust-root store,
// which sdk/go re-exports, declares no exported name for it (docs/SPEC.md
// trust-root-list-sync names none).
package rootsnapshot

import (
	"context"
	"errors"
)

// Snapshot is the platform trust-root store as one attestation-key
// appraisal judges by: the quarantined roots, the withdrawn fingerprints
// and the positions P of the lists held, all taken as of one state of the
// list records, so the positions name exactly the lists whose withdrawals
// the snapshot carries.
type Snapshot[P any] struct {
	// Quarantined are the fingerprints of the roots held in quarantine.
	Quarantined []string
	// Removed are the fingerprints of the roots withdrawn for the
	// attestation-key judgement.
	Removed []string
	// Positions are the positions of the lists the withdrawals are judged
	// by, sorted by purpose.
	Positions []P
}

// ErrNoReader is returned by Read when no reader of the store's type and
// position type is registered.
var ErrNoReader = errors.New("rootsnapshot: no platform trust-root snapshot reader registered")

// reader is the registered reader, a func(context.Context, S) (Snapshot[P], error).
var reader any

// Register sets the snapshot reader of stores of type S. The trust-root
// store registers it from its init function, before any appraisal runs.
// There is one reader: a second registration, or a nil reader, panics
// rather than silently replace the first and turn its store's snapshot
// reads into ErrNoReader refusals.
func Register[S any, P any](read func(context.Context, S) (Snapshot[P], error)) {
	if read == nil {
		panic("rootsnapshot: Register with a nil reader")
	}
	if reader != nil {
		panic("rootsnapshot: a platform trust-root snapshot reader is already registered")
	}
	reader = read
}

// Read returns the snapshot of store through the registered reader.
func Read[P any, S any](ctx context.Context, store S) (Snapshot[P], error) {
	read, ok := reader.(func(context.Context, S) (Snapshot[P], error))
	if !ok {
		return Snapshot[P]{}, ErrNoReader
	}
	return read(ctx, store)
}
