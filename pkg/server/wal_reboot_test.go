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

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	qrdbstorage "github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
)

// Issue #2290: after a reboot of an embedded node (passphrase barrier, local
// pebble behind encfs) the unseal succeeded and boot completion failed with
// "pebble: error when replaying WAL: encfs: block authentication failed".
// These tests drive the same path on real storage: a sealed boot, an unseal
// through the barrier service (which rotates the AEAD epoch), boot
// completion, writes, and an unclean stop (the data directory is copied
// while the node is still open, as a SIGKILL or power cut leaves it).

const walRebootPassphrase = "correct-horse-battery-staple"

func walRebootConfig(dataDir string) *qrdbsdk.DaemonConfig {
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Raft.DataDir = dataDir
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "pebble"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	cfg.Seal.Enabled = true
	cfg.Seal.Strategy = "passphrase"
	return cfg
}

// walRebootFirstBoot initialises the barrier and storage in dataDir and
// returns the open, unsealed node.
func walRebootFirstBoot(t testing.TB, dataDir string) *qrdbnode.Node {
	t.Helper()
	node, err := qrdbnode.NewStandaloneNode(context.Background(), walRebootConfig(dataDir), nil,
		qrdbnode.WithLogger(slog.Default()),
		qrdbnode.WithSealPassphrase([]byte(walRebootPassphrase)),
		serviceprincipal.Option())
	require.NoError(t, err)
	require.False(t, node.IsSealed(), "first boot must auto-unseal")
	return node
}

// walRebootUnsealBoot boots dataDir sealed, unseals it the way the sealed
// window does (BarrierUnseal, then node.Unseal to complete the boot) and
// returns the node and the boot-completion error.
func walRebootUnsealBoot(t testing.TB, dataDir string) (*qrdbnode.Node, error) {
	t.Helper()
	ctx := context.Background()
	node, err := qrdbnode.NewStandaloneNode(ctx, walRebootConfig(dataDir), nil,
		qrdbnode.WithLogger(slog.Default()),
		serviceprincipal.Option())
	require.NoError(t, err)
	require.True(t, node.IsSealed(), "a reboot without a passphrase must come up sealed")
	svc := node.Services()
	require.NotNil(t, svc)
	require.NotNil(t, svc.Barrier)
	require.NoError(t, svc.Barrier.BarrierUnseal(ctx, []byte(walRebootPassphrase)))
	return node, node.Unseal(ctx, qrdbsdk.Credentials{})
}

func walRebootBackend(node *qrdbnode.Node) *qrdbstorage.Backend {
	s := &Server{qrdbNode: node}
	return qrdbstorage.NewBackend(node.Client().KV(), s.storageCallContext()...)
}

func walRebootPut(t testing.TB, node *qrdbnode.Node, run, n int) {
	t.Helper()
	b := walRebootBackend(node)
	for i := 0; i < n; i++ {
		k, v := walRebootRecord(run, i)
		require.NoError(t, b.Put(context.Background(), k, v))
	}
}

func walRebootRecord(run, i int) (string, []byte) {
	return fmt.Sprintf("xkms/wal2290/r%d/k%04d", run, i),
		[]byte(fmt.Sprintf("run-%d-record-%d-%0200d", run, i, i))
}

func walRebootCheck(t testing.TB, node *qrdbnode.Node, runs, n int) {
	t.Helper()
	b := walRebootBackend(node)
	for run := 0; run < runs; run++ {
		for i := 0; i < n; i++ {
			k, want := walRebootRecord(run, i)
			got, err := b.Get(context.Background(), k)
			require.NoError(t, err, "record %s", k)
			require.Equal(t, want, got, "record %s", k)
		}
	}
}

// walRebootCrashCopy copies src to a fresh directory while the node that
// owns src is still open: the copy is the state an unclean stop leaves.
func walRebootCrashCopy(t testing.TB, src string) string {
	t.Helper()
	// The node is still open, so background work its boot started (WAL
	// replay, epoch writes, flushes) can still be writing. A copy taken file
	// by file while that runs mixes states from different instants: a WAL
	// block torn by the copy, not by the crash, fails encfs authentication
	// on replay. Copy only a quiescent store: wait until the files stop
	// changing, copy, and take the copy only if nothing changed during it.
	const attempts = 200
	before := walRebootQuiesce(t, src)
	for range attempts {
		dst, err := walRebootCopyTree(t, src)
		// A file the node removes mid-copy (a rotated WAL segment, a
		// replaced temp file) means the store changed: retry like any
		// other change. Any other copy error is a real failure.
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			require.NoError(t, err)
		}
		if err == nil && walRebootSameState(before, walRebootTreeState(t, src)) {
			return dst
		}
		require.NoError(t, os.RemoveAll(dst))
		before = walRebootQuiesce(t, src)
	}
	t.Fatalf("crash copy: %s kept changing across %d copy attempts", src, attempts)
	return ""
}

// walRebootFileState is what the crash copy compares to tell that a file did
// not change while it was copied.
type walRebootFileState struct {
	size    int64
	modTime time.Time
}

// walRebootTreeState records the size and modification time of every regular
// file under root.
func walRebootTreeState(t testing.TB, root string) map[string]walRebootFileState {
	t.Helper()
	state := make(map[string]walRebootFileState)
	require.NoError(t, filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			// The node removes WAL segments while the test walks: a file
			// gone between readdir and lstat is not part of the state.
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode().IsRegular() {
			state[p] = walRebootFileState{size: fi.Size(), modTime: fi.ModTime()}
		}
		return nil
	}))
	return state
}

// TestWalRebootTreeState_FilesRemovedMidWalk walks a tree while a goroutine
// removes its files, as the node deletes WAL segments while the reboot test
// walks its data directory. A file that vanishes between readdir and lstat
// is not an error.
func TestWalRebootTreeState_FilesRemovedMidWalk(t *testing.T) {
	root := t.TempDir()
	for round := 0; round < 20; round++ {
		var paths []string
		for d := 0; d < 10; d++ {
			dir := filepath.Join(root, fmt.Sprintf("r%d-d%d", round, d))
			require.NoError(t, os.MkdirAll(dir, 0o700))
			for f := 0; f < 50; f++ {
				p := filepath.Join(dir, fmt.Sprintf("seg-%03d", f))
				require.NoError(t, os.WriteFile(p, []byte("wal"), 0o600))
				paths = append(paths, p)
			}
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			for _, p := range paths {
				_ = os.Remove(p)
			}
		}()
		for removing := true; removing; {
			select {
			case <-done:
				removing = false
			default:
			}
			state := walRebootTreeState(t, root)
			for p := range state {
				require.True(t, strings.HasPrefix(p, root), "walk left the root: %s", p)
			}
		}
	}
}

func walRebootSameState(a, b map[string]walRebootFileState) bool {
	if len(a) != len(b) {
		return false
	}
	for p, s := range a {
		o, ok := b[p]
		if !ok || o.size != s.size || !o.modTime.Equal(s.modTime) {
			return false
		}
	}
	return true
}

// walRebootQuiesce waits until no file under root has changed for a settle
// window, so the open node has flushed and stopped writing, and returns that
// state.
func walRebootQuiesce(t testing.TB, root string) map[string]walRebootFileState {
	t.Helper()
	const settle = 200 * time.Millisecond
	deadline := time.Now().Add(30 * time.Second)
	prev := walRebootTreeState(t, root)
	for {
		time.Sleep(settle)
		cur := walRebootTreeState(t, root)
		if walRebootSameState(prev, cur) {
			return cur
		}
		if time.Now().After(deadline) {
			t.Fatalf("crash copy: %s did not stop changing within 30s", root)
		}
		prev = cur
	}
}

// walRebootCopyTree copies every directory and regular file under src to a
// fresh t.TempDir().
func walRebootCopyTree(t testing.TB, src string) (string, error) {
	t.Helper()
	dst := t.TempDir()
	err := filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if fi.IsDir() {
			return os.MkdirAll(target, fi.Mode().Perm()|0o700)
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fi.Mode().Perm())
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
	return dst, err
}

// walRebootStoreBytes is the size on disk of the main store's WAL and
// sstables: what a crash copy of dataDir would carry.
func walRebootStoreBytes(t testing.TB, dataDir string) int64 {
	t.Helper()
	var total int64
	for _, pattern := range []string{"*.log", "*.sst"} {
		files, err := filepath.Glob(filepath.Join(dataDir, "pebble", pattern))
		require.NoError(t, err)
		for _, f := range files {
			fi, err := os.Stat(f)
			require.NoError(t, err)
			total += fi.Size()
		}
	}
	return total
}

// walRebootSyncedPut writes n records of run and makes them durable before
// any crash copy is taken. qrdb v0.51.0-alpha exposes no WAL sync on the
// embedded node (its standalone pebble opens with SyncWrites=false and no
// write mode syncs the WAL), so the durability boundary is a clean Close,
// which syncs the WAL. The boundary is verified on disk: the store's bytes
// grew past what they were before the writes. The node is then rebooted
// sealed and unsealed (rotating the epoch) and returned running, so a crash
// copy taken from it stops a process whose records are all synced.
func walRebootSyncedPut(t testing.TB, node *qrdbnode.Node, dataDir string, run, n int) *qrdbnode.Node {
	t.Helper()
	before := walRebootStoreBytes(t, dataDir)
	walRebootPut(t, node, run, n)
	require.NoError(t, node.Close())
	require.Greater(t, walRebootStoreBytes(t, dataDir), before,
		"run %d: the records must be on disk before the crash copy", run)
	node, err := walRebootUnsealBoot(t, dataDir)
	require.NoError(t, err, "run %d: boot completion after the synced close", run)
	return node
}

const walRebootRecords = 64

// (1) Unclean stop after synced writes, then a sealed reboot and unseal.
func TestWALReboot_UncleanStopReopensIntact(t *testing.T) {
	dir := t.TempDir()
	node := walRebootFirstBoot(t, dir)
	node = walRebootSyncedPut(t, node, dir, 0, walRebootRecords)
	crashed := walRebootCrashCopy(t, dir)
	require.NoError(t, node.Close())

	node, err := walRebootUnsealBoot(t, crashed)
	t.Cleanup(func() { _ = node.Close() })
	require.NoError(t, err, "boot completion after unseal")
	walRebootCheck(t, node, 1, walRebootRecords)
}

// (2) The board's sequence: several reboots, each unseal rotating the
// barrier AEAD epoch, writes between them, unclean stops throughout.
func TestWALReboot_EpochRotationAcrossUncleanRestarts(t *testing.T) {
	dir := t.TempDir()
	node := walRebootFirstBoot(t, dir)
	node = walRebootSyncedPut(t, node, dir, 0, walRebootRecords)
	dir = walRebootCrashCopy(t, dir)
	require.NoError(t, node.Close())

	const runs = 4
	for run := 1; run < runs; run++ {
		var err error
		node, err = walRebootUnsealBoot(t, dir)
		require.NoError(t, err, "boot completion after unseal, restart %d", run)
		walRebootCheck(t, node, run, walRebootRecords)
		node = walRebootSyncedPut(t, node, dir, run, walRebootRecords)
		dir = walRebootCrashCopy(t, dir)
		require.NoError(t, node.Close())
	}

	node, err := walRebootUnsealBoot(t, dir)
	t.Cleanup(func() { _ = node.Close() })
	require.NoError(t, err, "boot completion after unseal, final restart")
	walRebootCheck(t, node, runs, walRebootRecords)
}

// (2b) The same with clean stops between the epoch rotations and an
// unclean stop only at the end: the WAL replayed fine after its last write
// and only failed on a later boot.
func TestWALReboot_CleanRestartsThenUncleanStop(t *testing.T) {
	dir := t.TempDir()
	node := walRebootFirstBoot(t, dir)
	walRebootPut(t, node, 0, walRebootRecords)
	require.NoError(t, node.Close())

	const runs = 4
	for run := 1; run < runs; run++ {
		var err error
		node, err = walRebootUnsealBoot(t, dir)
		require.NoError(t, err, "boot completion after unseal, restart %d", run)
		walRebootCheck(t, node, run, walRebootRecords)
		if run < runs-1 {
			walRebootPut(t, node, run, walRebootRecords)
			require.NoError(t, node.Close())
		}
	}
	// Last run: no new writes (the board's WAL was idle for an hour), then
	// an unclean stop and two more reboots.
	dir = walRebootCrashCopy(t, dir)
	require.NoError(t, node.Close())
	for i := 0; i < 2; i++ {
		var err error
		node, err = walRebootUnsealBoot(t, dir)
		require.NoError(t, err, "boot completion after unseal, idle restart %d", i)
		walRebootCheck(t, node, runs-1, walRebootRecords)
		dir = walRebootCrashCopy(t, dir)
		require.NoError(t, node.Close())
	}
}

// (3) A boot-completion failure after the unseal is reported precisely:
// the sealed window returns a QRDBNodeError naming the stage, and the
// encfs cause stays reachable with errors.Is.
func TestWALReboot_BootCompletionFailureIsPrecise(t *testing.T) {
	dir := t.TempDir()
	node := walRebootFirstBoot(t, dir)
	walRebootPut(t, node, 0, walRebootRecords)
	require.NoError(t, node.Close())
	walRebootCorruptInteriorWALBlock(t, dir)

	node, err := qrdbnode.NewStandaloneNode(context.Background(), walRebootConfig(dir), nil,
		qrdbnode.WithLogger(slog.Default()), serviceprincipal.Option())
	require.NoError(t, err)
	t.Cleanup(func() { _ = node.Close() })
	require.True(t, node.IsSealed())

	// Unseal only once serveSealedWindow has passed its IsSealed check and
	// is opening the window: unsealing earlier makes it return nil at once
	// without ever completing the boot.
	s := testSealedWindowServer(t, createMinimalConfig(t))
	entered := make(chan struct{})
	s.logger = slog.New(&walRebootSignalHandler{
		Handler: slog.Default().Handler(),
		match:   "opening the sealed-window listener",
		signal:  func() { close(entered) },
		once:    &sync.Once{},
	})
	done := make(chan error, 1)
	go func() { done <- s.serveSealedWindow(node) }()
	select {
	case <-entered:
	case err = <-done:
		t.Fatalf("serveSealedWindow returned %v before opening the sealed window", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serveSealedWindow did not open the sealed window")
	}
	require.NoError(t, node.Services().Barrier.BarrierUnseal(context.Background(), []byte(walRebootPassphrase)))

	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("serveSealedWindow did not return after the barrier was unsealed")
	}
	require.Error(t, err, "a corrupt interior WAL block must fail boot completion")
	var nodeErr *QRDBNodeError
	require.ErrorAs(t, err, &nodeErr)
	require.Equal(t, node.IsSealed(), nodeErr.Resealed)
	require.Equal(t, "complete boot after sealed window", nodeErr.Stage)
	// go-qrdb's encfs.ErrAuthFailed: sdk/go does not re-export it and tests
	// import go-qrdb only through sdk/go (docs/18 V40), so match its text.
	require.ErrorContains(t, err, walRebootEncfsAuthFailed)
}

// walRebootEncfsAuthFailed is the text of go-qrdb encfs.ErrAuthFailed, the
// error a WAL block that fails AES-GCM authentication returns on replay.
const walRebootEncfsAuthFailed = "encfs: block authentication failed"

// walRebootCorruptInteriorWALBlock flips one byte in the middle of the main
// store's newest WAL, inside a full encfs block that is not the trailing
// one. Unlike a torn tail, this is corruption no WAL replay may tolerate, so
// boot completion fails the same way before and after the encfs tail fix.
func walRebootCorruptInteriorWALBlock(t testing.TB, dataDir string) {
	t.Helper()
	logs, err := filepath.Glob(filepath.Join(dataDir, "pebble", "*.log"))
	require.NoError(t, err)
	require.NotEmpty(t, logs)
	w := logs[len(logs)-1]
	f, err := os.OpenFile(w, os.O_RDWR, 0)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	fi, err := f.Stat()
	require.NoError(t, err)
	// 133-byte header plus at least two 4124-byte blocks: the middle byte
	// then sits in a full block ahead of the trailing one.
	require.Greater(t, fi.Size(), int64(133+2*4124), "the WAL must hold full blocks")
	off := fi.Size() / 2
	b := make([]byte, 1)
	_, err = f.ReadAt(b, off)
	require.NoError(t, err)
	b[0] ^= 0xff
	_, err = f.WriteAt(b, off)
	require.NoError(t, err)
}

// walRebootSignalHandler calls signal once, on the first record whose
// message contains match, then passes every record on.
type walRebootSignalHandler struct {
	slog.Handler
	match  string
	signal func()
	once   *sync.Once
}

func (h *walRebootSignalHandler) Handle(ctx context.Context, r slog.Record) error {
	if strings.Contains(r.Message, h.match) {
		h.once.Do(h.signal)
	}
	return h.Handler.Handle(ctx, r)
}

func (h *walRebootSignalHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	c := *h
	c.Handler = h.Handler.WithAttrs(attrs)
	return &c
}

func (h *walRebootSignalHandler) WithGroup(name string) slog.Handler {
	c := *h
	c.Handler = h.Handler.WithGroup(name)
	return &c
}
