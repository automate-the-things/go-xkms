// Copyright (c) 2026 Jeremy Hahn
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

package keyrelease

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// heldNonces holds the Consume of the key held until gate closes, as a
// nonce store slow to answer for one key does; every other key's Consume
// answers at once.
type heldNonces struct {
	f       *fixture
	held    string
	started chan struct{}
	gate    chan struct{}
}

func (n heldNonces) Consume(tenant, caller, keyID string, nonce []byte) (time.Time, error) {
	if keyID == n.held {
		close(n.started)
		<-n.gate
	}
	return n.f.nonces.Consume(tenant, caller, keyID, nonce)
}

// heldRecords holds the guarded write of the key held until gate closes,
// as a record store slow to answer for one key does.
type heldRecords struct {
	*memRecords
	held    string
	started chan struct{}
	gate    chan struct{}
}

func (h heldRecords) CompareAndPut(ctx context.Context, tenant string, expected, next *keypolicy.Record) (bool, error) {
	if next.KeyID == h.held {
		close(h.started)
		<-h.gate
	}
	return h.memRecords.CompareAndPut(ctx, tenant, expected, next)
}

// A nonce or record store slow to answer for one key delays no release of
// another key: each key's decisions take a lock of the key's own, not one
// shared with keys that hash alike. Enough other keys are released that a
// lock shared by any fixed set of stripes would hold one of them.
func TestReleaseKey_SlowStoreDelaysNoOtherKey(t *testing.T) {
	const others = 1000
	for _, tc := range []struct {
		name string
		hold func(f *fixture, started, gate chan struct{}) *Releaser
	}{
		{"nonce store", func(f *fixture, started, gate chan struct{}) *Releaser {
			r, err := NewReleaser(testRegistry(t), heldNonces{f: f, held: testKeyID, started: started, gate: gate},
				f.records, f.sink, WithClock(func() time.Time { return testNow }))
			require.NoError(t, err)
			return r
		}},
		{"record store", func(f *fixture, started, gate chan struct{}) *Releaser {
			r, err := NewReleaser(testRegistry(t), f.nonces,
				heldRecords{memRecords: f.records, held: testKeyID, started: started, gate: gate},
				f.sink, WithClock(func() time.Time { return testNow }))
			require.NoError(t, err)
			return r
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			started, gate := make(chan struct{}), make(chan struct{})
			f.r = tc.hold(f, started, gate)

			held, _ := f.request(t)
			heldDone := make(chan error, 1)
			go func() {
				_, err := f.r.ReleaseKey(context.Background(), held)
				heldDone <- err
			}()
			released := false
			defer func() {
				close(gate)
				err := <-heldDone
				if released {
					require.NoError(t, err, "the held release completes once its store answers")
					f.r.locksMu.Lock()
					defer f.r.locksMu.Unlock()
					require.Empty(t, f.r.locks, "a key's lock is dropped once no release holds it")
				}
			}()
			<-started

			for i := range others {
				keyID := fmt.Sprintf("other-%d", i)
				req, a := f.request(t)
				req.Record.KeyID = keyID
				req.Nonce = f.issue(t, keyID, testNow.Add(-time.Minute))
				bind(t, req, a)
				done := make(chan error, 1)
				go func() {
					_, err := f.r.ReleaseKey(context.Background(), req)
					done <- err
				}()
				select {
				case err := <-done:
					require.NoError(t, err, "key %s", keyID)
				case <-time.After(5 * time.Second):
					t.Fatalf("the release of key %s waited on the slow %s of key %s", keyID, tc.name, testKeyID)
				}
			}
			released = true
		})
	}
}
