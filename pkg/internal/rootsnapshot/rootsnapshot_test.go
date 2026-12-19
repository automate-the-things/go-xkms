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

package rootsnapshot

import (
	"context"
	"errors"
	"testing"
)

type store struct{ name string }

func TestRead_RegisteredReaderServesItsStoreType(t *testing.T) {
	prev := reader
	t.Cleanup(func() { reader = prev })

	Register(func(_ context.Context, s *store) (Snapshot[int], error) {
		return Snapshot[int]{Removed: []string{s.name}, Positions: []int{7}}, nil
	})
	snap, err := Read[int](context.Background(), &store{name: "fp"})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(snap.Removed) != 1 || snap.Removed[0] != "fp" || len(snap.Positions) != 1 || snap.Positions[0] != 7 {
		t.Fatalf("Read = %+v, want the registered reader's snapshot", snap)
	}

	// Another store or position type has no reader: the read fails closed.
	if _, err := Read[string](context.Background(), &store{}); !errors.Is(err, ErrNoReader) {
		t.Fatalf("Read of another position type: err = %v, want ErrNoReader", err)
	}
	if _, err := Read[int](context.Background(), "not a store"); !errors.Is(err, ErrNoReader) {
		t.Fatalf("Read of another store type: err = %v, want ErrNoReader", err)
	}
}

func TestRead_NoReaderFailsClosed(t *testing.T) {
	prev := reader
	t.Cleanup(func() { reader = prev })
	reader = nil

	if _, err := Read[int](context.Background(), &store{}); !errors.Is(err, ErrNoReader) {
		t.Fatalf("Read with no reader: err = %v, want ErrNoReader", err)
	}
}
