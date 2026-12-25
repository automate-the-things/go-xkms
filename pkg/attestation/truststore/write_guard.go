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

package truststore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// writeGuardEntityType is the entity namespace of the store's write guard.
const writeGuardEntityType = "trust_root_write_guard"

// writeGuardName names the one guard record every writer of the store
// shares.
const writeGuardName = "writes"

// writeGuardLease is how long a holder keeps the guard. A holder that
// stops (a crashed process) leaves a record a later writer takes over once
// the lease has passed; the holder's own writes are bound to the lease, so
// it stops writing writeGuardMargin before the lease ends, so it cannot
// write after the guard has passed to another writer.
const writeGuardLease = 30 * time.Second

// writeGuardMargin is how long before its lease ends a holder stops
// writing: a write it starts in time commits before another writer may
// take the guard over, whatever the storage's latency or the writers'
// clock skew up to the margin.
const writeGuardMargin = writeGuardLease / 3

// writeGuardPoll is how long a writer waits before reading a held guard
// again.
const writeGuardPoll = 5 * time.Millisecond

// writeGuardRelease bounds the release of the guard, which runs even when
// the writer's own context is done.
const writeGuardRelease = 5 * time.Second

// writeGuardEntity is the guard record: present while a writer holds the
// store.
type writeGuardEntity struct {
	ID      uint64    `json:"id"`
	Name    string    `json:"name" index:"unique"`
	Holder  string    `json:"holder"`
	Expires time.Time `json:"expires"`
}

// EntityID returns the entity's unique identifier.
func (e *writeGuardEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *writeGuardEntity) SetEntityID(id uint64) { e.ID = id }

// lockWrites takes the store's write guard. The storage offers no
// transaction over a root record and a list record, so every write that
// judges one by the other (an import, a seed, a removal, a
// reclassification, a list apply) runs under this one guard, whichever
// store instance makes it: the records a write is judged by cannot change
// between its check and its commit, and a check that fails or cannot be
// read leaves nothing written (docs/SPEC.md trust-root-list-sync).
//
// It returns the context the guarded writes run under, bound to the lease,
// and the release, which the caller defers. It waits while another writer
// holds the guard, until ctx is done.
func (s *DAOStore) lockWrites(ctx context.Context) (context.Context, func(), error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: fmt.Errorf("trust-root write guard holder: %w", err)}
	}
	holder := hex.EncodeToString(nonce[:])
	id := s.guardIDGen.NextID(&writeGuardEntity{Name: writeGuardName})
	lease, margin := writeGuardLease, writeGuardMargin
	if s.guardLease > 0 {
		lease, margin = s.guardLease, s.guardLease/3
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, fmt.Errorf("trust-root write guard: %w", err)
		}
		mine := &writeGuardEntity{ID: id, Name: writeGuardName, Holder: holder, Expires: time.Now().UTC().Add(lease)}
		taken, err := s.guard.SaveIfAbsent(ctx, mine)
		if err != nil {
			return nil, nil, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: fmt.Errorf("trust-root write guard: %w", err)}
		}
		if !taken {
			held, err := s.guard.Get(ctx, id)
			switch {
			case qrdbsdk.IsDAONotFound(err):
				continue
			case err != nil:
				return nil, nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust-root write guard: %w", err)}
			case time.Now().After(held.Expires):
				// The holder's lease has passed: take the guard over
				// against the record read, so one writer takes it.
				taken, err = s.guard.CompareAndSwap(ctx, held, mine)
				if err != nil {
					return nil, nil, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: fmt.Errorf("trust-root write guard: %w", err)}
				}
			}
		}
		if taken {
			// The holder's writes stop writeGuardMargin before the lease
			// ends, so none of them commits after another writer may take
			// the guard over.
			leaseEnd := mine.Expires.Add(-margin)
			fenced, err := s.holdFence(ctx, holder)
			if err != nil {
				releaseCtx, done := context.WithTimeout(context.Background(), writeGuardRelease)
				_, _ = s.guard.DeleteIfMatch(releaseCtx, mine)
				done()
				return nil, nil, err
			}
			// Every write the holder makes commits only while the guard
			// record is still the holder's (saveGuarded): a write the
			// deadline does not stop in time is refused by the storage once
			// another writer has taken the guard over.
			guarded, cancel := context.WithDeadline(fenced, leaseEnd)
			release := func() {
				cancel()
				releaseCtx, done := context.WithTimeout(context.Background(), writeGuardRelease)
				defer done()
				// Only this holder's record is removed: a guard taken over
				// after the lease passed stays with its new holder. A
				// release that fails leaves the record to expire.
				_, _ = s.guard.DeleteIfMatch(releaseCtx, mine)
			}
			return guarded, release, nil
		}
		timer := time.NewTimer(writeGuardPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, nil, fmt.Errorf("trust-root write guard: %w", ctx.Err())
		case <-timer.C:
		}
	}
}
