package qrdb

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fixtures under testdata were written by go-xkms's own NewFile and
// NewPebble at past commits on main (testdata/README.md names each commit).
// Every fixture holds the same keys.
var legacyFixtureKeys = map[string]string{
	"keys/default/legacy-a": "material-a",
	"keys/default/legacy-b": "material-b",
	"keyversion/legacy-a":   "v1",
}

// copyLegacyFixture copies a fixture into a temporary directory, because
// Pebble and the file store write to the directory they open.
func copyLegacyFixture(t *testing.T, release, engine string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), engine)
	if err := os.CopyFS(path, os.DirFS(filepath.Join("testdata", release, engine))); err != nil {
		t.Fatalf("copy %s %s fixture: %v", release, engine, err)
	}
	return path
}

// TestUpgrade_LegacyStoreReadsUpdatesAndReopens opens each store an earlier
// go-xkms wrote with the current constructors: every key written before the
// upgrade reads back, accepts a plain and a guarded update, and the updates
// survive a further reopen. legacy-v0.58.5 is main's store before the
// synchronous write path; legacy-v0.51.0/pebble is the oldest Pebble store.
func TestUpgrade_LegacyStoreReadsUpdatesAndReopens(t *testing.T) {
	cases := []struct {
		release string
		engine  string
		open    func(path string) (*Backend, error)
	}{
		{release: "legacy-v0.58.5", engine: "file", open: NewFile},
		{release: "legacy-v0.58.5", engine: "pebble", open: NewPebble},
		{release: "legacy-v0.51.0", engine: "pebble", open: NewPebble},
	}
	for _, tc := range cases {
		t.Run(tc.release+"/"+tc.engine, func(t *testing.T) {
			ctx := t.Context()
			path := copyLegacyFixture(t, tc.release, tc.engine)

			current := mustOpen(t, tc.open, path)
			assertLegacyValues(t, current, legacyFixtureKeys)
			if err := current.Put(ctx, "keys/default/legacy-a", []byte("material-a2")); err != nil {
				t.Fatalf("update legacy key: %v", err)
			}
			swapped, _, err := current.CompareAndSwap(ctx, "keyversion/legacy-a", []byte("v1"), []byte("v2"))
			if err != nil || !swapped {
				t.Fatalf("compare-and-swap legacy key: swapped=%v err=%v", swapped, err)
			}
			swapped, _, err = current.CompareAndSwap(ctx, "keyversion/legacy-a", []byte("v1"), []byte("v3"))
			if err != nil || swapped {
				t.Fatalf("compare-and-swap on a stale value: swapped=%v err=%v, want refused", swapped, err)
			}
			if err := current.Close(); err != nil {
				t.Fatalf("close upgraded %s backend: %v", tc.engine, err)
			}

			reopened := mustOpen(t, tc.open, path)
			t.Cleanup(func() { _ = reopened.Close() })
			assertLegacyValues(t, reopened, map[string]string{
				"keys/default/legacy-a": "material-a2",
				"keys/default/legacy-b": "material-b",
				"keyversion/legacy-a":   "v2",
			})
		})
	}
}

// TestUpgrade_V0510FileStoreRefusedWithFormatMismatch: the file engine's
// on-disk format moved from version 3 to 4 after go-qrdb v0.51.0-alpha and
// qrdb ships no migration, so NewFile must refuse a v0.51.0 file store with
// the format-version mismatch, never half-read it.
func TestUpgrade_V0510FileStoreRefusedWithFormatMismatch(t *testing.T) {
	path := copyLegacyFixture(t, "legacy-v0.51.0", "file")
	b, err := NewFile(path)
	if err == nil {
		_ = b.Close()
		t.Fatal("v0.51.0 file store opened, want the format-version mismatch")
	}
	var fe *FactoryError
	if !errors.As(err, &fe) || fe.Engine != "file" {
		t.Fatalf("open error = %v (%T), want a file *FactoryError", err, err)
	}
	if got := fmt.Sprintf("%T", fe.Err); got != "*file.FormatVersionMismatchError" {
		t.Fatalf("open error cause = %s (%v), want *file.FormatVersionMismatchError", got, fe.Err)
	}
	if want := "format version 3 does not match this build's 4"; !strings.Contains(err.Error(), want) {
		t.Fatalf("open error = %q, want it to contain %q", err, want)
	}
}

func assertLegacyValues(t *testing.T, b *Backend, want map[string]string) {
	t.Helper()
	for k, v := range want {
		got, err := b.Get(t.Context(), k)
		if err != nil || string(got) != v {
			t.Fatalf("%s = %q (err %v), want %q", k, got, err, v)
		}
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
