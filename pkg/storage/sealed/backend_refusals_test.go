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

package sealed

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TestBackend_Refusals: every write or guarded delete the barrier cannot
// complete is refused with its typed error and leaves the inner store as it
// was -- nothing written where nothing was, the stored envelope untouched
// where one was.
func TestBackend_Refusals(t *testing.T) {
	const key = "key"
	stored := []byte("stored")

	tests := []struct {
		name string
		// inner is the store under the backend; nil means a fresh Memory store.
		inner  storage.Backend
		sealer *mockSealer
		// seed is written through a working sealer before the call; nil writes nothing.
		seed    []byte
		call    func(ctx context.Context, b *Backend) error
		wantErr error
	}{
		{
			name:    "Put refuses a value the barrier cannot seal",
			sealer:  &mockSealer{canSeal: true, sealErr: errors.New("seal broken")},
			call:    func(ctx context.Context, b *Backend) error { return b.Put(ctx, key, []byte("data")) },
			wantErr: ErrSealFailed,
		},
		{
			name:   "PutIfAbsent refuses a value the barrier cannot seal",
			sealer: &mockSealer{canSeal: true, sealErr: errors.New("seal broken")},
			call: func(ctx context.Context, b *Backend) error {
				_, err := b.PutIfAbsent(ctx, key, []byte("data"))
				return err
			},
			wantErr: ErrSealFailed,
		},
		{
			name:   "PutIfAllAbsent refuses a value the barrier cannot seal",
			sealer: &mockSealer{canSeal: true, sealErr: errors.New("seal broken")},
			call: func(ctx context.Context, b *Backend) error {
				_, err := b.PutIfAllAbsent(ctx, key, []byte("data"), "fence")
				return err
			},
			wantErr: ErrSealFailed,
		},
		{
			// noCADBackend hides every optional capability of the inner store,
			// fenced creation included.
			name:   "PutIfAllAbsent refuses an inner store without fenced creation",
			inner:  noCADBackend{storage.NewMemory()},
			sealer: &mockSealer{canSeal: true},
			call: func(ctx context.Context, b *Backend) error {
				_, err := b.PutIfAllAbsent(ctx, key, []byte("data"), "fence")
				return err
			},
			wantErr: storage.ErrFencedCreateUnsupported,
		},
		{
			name:   "CompareAndDelete refuses a stored value the barrier cannot open",
			sealer: &mockSealer{canSeal: true, unsealErr: errors.New("unseal broken")},
			seed:   stored,
			call: func(ctx context.Context, b *Backend) error {
				_, err := b.CompareAndDelete(ctx, key, stored)
				return err
			},
			wantErr: ErrUnsealFailed,
		},
		{
			// An empty plaintext is still authenticated: a tampered envelope must
			// not "match" an empty guard.
			name:   "CompareAndDelete refuses an empty stored value that fails authentication",
			sealer: &mockSealer{canSeal: true, unsealIntoErr: errors.New("tag mismatch")},
			seed:   []byte{},
			call: func(ctx context.Context, b *Backend) error {
				_, err := b.CompareAndDelete(ctx, key, nil)
				return err
			},
			wantErr: ErrUnsealFailed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			inner := tt.inner
			if inner == nil {
				inner = storage.NewMemory()
			}

			var before []byte
			if tt.seed != nil {
				seeder, err := New(inner, &mockSealer{canSeal: true}, nil)
				if err != nil {
					t.Fatalf("New (seeder) failed: %v", err)
				}
				if err := seeder.Put(ctx, key, tt.seed); err != nil {
					t.Fatalf("seed Put failed: %v", err)
				}
				if before, err = inner.Get(ctx, key); err != nil {
					t.Fatalf("seed Get failed: %v", err)
				}
			}

			b, err := New(inner, tt.sealer, nil)
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}

			if err := tt.call(ctx, b); !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}

			after, err := inner.Get(ctx, key)
			if before == nil {
				if !errors.Is(err, storage.ErrNotFound) {
					t.Fatalf("inner Get after refusal = %q, %v; want ErrNotFound", after, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("inner Get after refusal failed: %v", err)
			}
			if string(after) != string(before) {
				t.Fatalf("stored value changed on refusal: got %q, want %q", after, before)
			}
		})
	}
}
