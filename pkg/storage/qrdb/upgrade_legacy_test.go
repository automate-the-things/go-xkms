package qrdb

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// newLegacyEmbedded is the embedded stack as it was before #2252: writes go
// through FastStateMachine, and Pebble runs the small-footprint config with
// SyncWrites off. It exists to write fixtures the way an installation that
// predates the synchronous state machine wrote them.
// TestUpgrade_LegacyFastStateMachineStoreReadsAndUpdates opens the file and
// Pebble stores that qrdb v0.51.0-alpha (the release before #2252) wrote
// through FastStateMachine, committed under testdata/legacy-v0.51.0 by
// testdata/legacygen, with the current constructors: every key acknowledged
// before the upgrade reads back, accepts a plain and a guarded update, and
// the updates survive a further reopen. The file engine's on-disk format
// moved from version 3 to 4 after v0.51.0-alpha and qrdb ships no migration
// (pre-release: old data fails with a clear error, no compatibility path),
// so a v0.51.0-alpha file store must be refused at open, never half-read.
// Each fixture is copied into a temporary directory first, because Pebble
// and the file store write to it.
func TestUpgrade_LegacyFastStateMachineStoreReadsAndUpdates(t *testing.T) {
	engines := []struct {
		name    string
		open    func(path string) (*Backend, error)
		refused bool // the open must fail
	}{
		{name: "file", open: NewFile, refused: true},
		{name: "pebble", open: NewPebble},
	}
	keys := map[string][]byte{
		"keys/default/legacy-a": []byte("material-a"),
		"keys/default/legacy-b": []byte("material-b"),
		"keyversion/legacy-a":   []byte("v1"),
	}

	for _, eng := range engines {
		t.Run(eng.name, func(t *testing.T) {
			ctx := t.Context()
			path := filepath.Join(t.TempDir(), eng.name)
			fixture := filepath.Join("testdata", "legacy-v0.51.0", eng.name)
			if err := os.CopyFS(path, os.DirFS(fixture)); err != nil {
				t.Fatalf("copy v0.51.0-alpha %s fixture: %v", eng.name, err)
			}

			if eng.refused {
				b, err := eng.open(path)
				if err == nil {
					_ = b.Close()
					t.Fatalf("v0.51.0-alpha %s store opened, want the open refused", eng.name)
				}
				return
			}

			current := mustOpen(t, eng.open, path)
			for k, want := range keys {
				got, err := current.Get(ctx, k)
				if err != nil {
					t.Fatalf("legacy key %s unreadable after upgrade: %v", k, err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("legacy key %s = %q after upgrade, want %q", k, got, want)
				}
			}
			if err := current.Put(ctx, "keys/default/legacy-a", []byte("material-a2")); err != nil {
				t.Fatalf("update legacy key: %v", err)
			}
			swapped, _, err := current.CompareAndSwap(ctx, "keyversion/legacy-a", []byte("v1"), []byte("v2"))
			if err != nil || !swapped {
				t.Fatalf("compare-and-swap legacy key: swapped=%v err=%v", swapped, err)
			}
			if err := current.Close(); err != nil {
				t.Fatalf("close upgraded %s backend: %v", eng.name, err)
			}

			reopened := mustOpen(t, eng.open, path)
			t.Cleanup(func() { _ = reopened.Close() })
			for k, want := range map[string]string{
				"keys/default/legacy-a": "material-a2",
				"keys/default/legacy-b": "material-b",
				"keyversion/legacy-a":   "v2",
			} {
				got, err := reopened.Get(ctx, k)
				if err != nil || string(got) != want {
					t.Fatalf("%s after upgrade and reopen = %q (err %v), want %q", k, got, err, want)
				}
			}
		})
	}
}

func mustOpen(t *testing.T, open func(string) (*Backend, error), path string) *Backend {
	t.Helper()
	b, err := open(path)
	if err != nil {
		t.Fatal(fmt.Errorf("open %s with the current constructor: %w", path, err))
	}
	return b
}
