// Command legacygen writes the upgrade fixtures read by
// TestUpgrade_LegacyFastStateMachineStoreReadsAndUpdates.
//
// It is its own module, pinned to go-qrdb sdk/go v0.51.0-alpha (tag
// sdk/go/v0.51.0-alpha, 27e44a63), the release go-xkms shipped before the
// durable-writes row. It builds the embedded stack that release's xkms
// constructors built (FastStateMachine over the file or Pebble engine, behind
// a LocalBackend and the embedded transport), writes the fixture keys, and
// closes the engine so its files are complete on disk.
//
// Regenerate from this directory:
//
//	go run . ../legacy-v0.51.0
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	qrdbbackend "github.com/jeremyhahn/go-qrdb/pkg/backend"
	qrdbsm "github.com/jeremyhahn/go-qrdb/pkg/statemachine"
	qrdbstorage "github.com/jeremyhahn/go-qrdb/pkg/storage"
	qrdbfile "github.com/jeremyhahn/go-qrdb/pkg/storage/file"
	qrdbpebble "github.com/jeremyhahn/go-qrdb/pkg/storage/pebble"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/embedded"
)

// fixtureKeys must match the keys the upgrade test asserts.
var fixtureKeys = map[string]string{
	"keys/default/legacy-a": "material-a",
	"keys/default/legacy-b": "material-b",
	"keyversion/legacy-a":   "v1",
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: legacygen <output dir>")
		os.Exit(2)
	}
	out := os.Args[1]
	if err := os.RemoveAll(out); err != nil {
		fail(err)
	}
	engines := []struct {
		name string
		open func(path string) (qrdbstorage.Storage, error)
	}{
		{"file", func(path string) (qrdbstorage.Storage, error) { return qrdbfile.New(path) }},
		{"pebble", func(path string) (qrdbstorage.Storage, error) {
			return qrdbpebble.New(qrdbpebble.TestConfig(path))
		}},
	}
	for _, eng := range engines {
		if err := write(filepath.Join(out, eng.name), eng.open); err != nil {
			fail(fmt.Errorf("%s: %w", eng.name, err))
		}
	}
}

func write(path string, open func(string) (qrdbstorage.Storage, error)) error {
	ctx := context.Background()
	store, err := open(path)
	if err != nil {
		return fmt.Errorf("open storage: %w", err)
	}
	fsm := qrdbsm.NewFastStateMachine(1, 1, store)
	host := qrdbbackend.NewLocalBackend(fsm)
	tr, err := embedded.New(qrdbsdk.NewKVService(host, 1), qrdbsdk.NewAdminService(host))
	if err != nil {
		return fmt.Errorf("embedded transport: %w", err)
	}
	client, err := qrdbsdk.NewClient(tr)
	if err != nil {
		return fmt.Errorf("client: %w", err)
	}
	if err := client.Connect(ctx); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	keys := make([]string, 0, len(fixtureKeys))
	for k := range fixtureKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := client.KV().Put(ctx, k, []byte(fixtureKeys[k])); err != nil {
			return fmt.Errorf("put %s: %w", k, err)
		}
	}
	if err := client.Close(); err != nil {
		return fmt.Errorf("close client: %w", err)
	}
	if err := fsm.Close(ctx); err != nil {
		return fmt.Errorf("close state machine: %w", err)
	}
	if err := store.Close(); err != nil {
		return fmt.Errorf("close storage: %w", err)
	}
	return nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "legacygen:", err)
	os.Exit(1)
}
