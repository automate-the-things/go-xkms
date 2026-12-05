package qrdb

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbbackend "github.com/jeremyhahn/go-qrdb/sdk/go/backend"
	qrdbsm "github.com/jeremyhahn/go-qrdb/sdk/go/statemachine"
	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/embedded"
)

// newLegacyEmbedded is the embedded stack as it was before #2252: writes go
// through FastStateMachine, and Pebble runs the small-footprint config with
// SyncWrites off. It exists to write fixtures the way an installation that
// predates the synchronous state machine wrote them.
func newLegacyEmbedded(t *testing.T, store qrdbstorage.Storage) *Backend {
	t.Helper()
	fsm := qrdbsm.NewFastStateMachine(1, 1, store)
	host := qrdbbackend.NewLocalBackend(fsm)
	tr, err := embedded.New(qrdbsdk.NewKVService(host, 1), qrdbsdk.NewAdminService(host))
	if err != nil {
		t.Fatalf("legacy embedded transport: %v", err)
	}
	client, err := qrdbsdk.NewClient(tr)
	if err != nil {
		t.Fatalf("legacy client: %v", err)
	}
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("legacy connect: %v", err)
	}
	kv := client.KV()
	_, guarded := kv.(transport.GuardedKVClient)
	return newOwnedBackend(kv, &embeddedCloser{client: client, fsm: fsm, store: store}, guarded)
}

// TestUpgrade_LegacyFastStateMachineStoreReadsAndUpdates opens the file and
// Pebble stores that qrdb v0.51.0-alpha (the release before #2252) wrote
// through FastStateMachine, committed under testdata/legacy-v0.51.0 by
// testdata/legacygen, with the current constructors: every key acknowledged
// before the upgrade reads back, accepts a plain and a guarded update, and
// the updates survive a further reopen. Each fixture is copied into a
// temporary directory first, because Pebble and the file store write to it.
func TestUpgrade_LegacyFastStateMachineStoreReadsAndUpdates(t *testing.T) {
	engines := []struct {
		name string
		open func(path string) (*Backend, error)
	}{
		{name: "file", open: NewFile},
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
