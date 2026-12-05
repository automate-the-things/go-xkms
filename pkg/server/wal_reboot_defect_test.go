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
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	sdkstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	"github.com/stretchr/testify/require"

	qrdbstorage "github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
)

// The go-qrdb encfs WAL defect scenarios. (1b) and the zero-extended half
// of (2c) are fixed in the pinned go-qrdb and run here in the default tag
// set. The red reproductions of the torn half of (2c) and of (2d) in
// wal_reboot_repro_test.go (wal_repro tag, `make test-wal-repro`) assert the
// fixed behaviour and fail today; the TestWALRebootDefect_ guards below run
// the same scenarios in the default tag set and require that they still
// fail, so a required check exercises the defects. Once the pinned go-qrdb
// fixes one a guard fails: drop the guard and the wal_repro tag together.

// walRebootDefectObserver runs a scenario on the guard's T but records a
// failure instead of failing the guard. FailNow ends only the scenario's
// goroutine.
type walRebootDefectObserver struct {
	testing.TB
	failed bool
	msgs   []string
}

func (o *walRebootDefectObserver) Fail()        { o.failed = true }
func (o *walRebootDefectObserver) Failed() bool { return o.failed }
func (o *walRebootDefectObserver) FailNow()     { o.failed = true; runtime.Goexit() }
func (o *walRebootDefectObserver) Error(a ...any) {
	o.Fail()
	o.msgs = append(o.msgs, fmt.Sprint(a...))
}
func (o *walRebootDefectObserver) Errorf(f string, a ...any) {
	o.Fail()
	o.msgs = append(o.msgs, fmt.Sprintf(f, a...))
}
func (o *walRebootDefectObserver) Fatal(a ...any)            { o.Error(a...); o.FailNow() }
func (o *walRebootDefectObserver) Fatalf(f string, a ...any) { o.Errorf(f, a...); o.FailNow() }

// walRebootExpectDefect runs scenario on an observer and fails t unless the
// scenario fails, i.e. unless the encfs defect still reproduces.
func walRebootExpectDefect(t *testing.T, repro string, scenario func(testing.TB)) {
	t.Helper()
	obs := &walRebootDefectObserver{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		scenario(obs)
	}()
	<-done
	if !obs.failed {
		t.Fatalf("%s now passes: go-qrdb fixed this encfs WAL defect. Drop this guard and the "+
			"wal_repro build tag on %s so the reproduction runs in the default tag set.", t.Name(), repro)
	}
	t.Logf("encfs defect still reproduces: %s", strings.Join(obs.msgs, "; "))
}

// (1b) Acknowledged but unsynced writes survive an unclean stop. go-qrdb
// v0.58.6-alpha fixed this encfs defect, so the reproduction runs in the
// default tag set.
func TestWALReboot_UnsyncedAcknowledgedWritesSurviveUncleanStop(t *testing.T) {
	walRebootUnsyncedScenario(t)
}

// (2c) A zero-extended WAL tail replays. go-qrdb v0.58.6-alpha fixed this
// half of the encfs defect, so the reproduction runs in the default tag set.
func TestWALReboot_ZeroExtendedTailReplays(t *testing.T) {
	for _, delta := range walRebootZeroExtendDeltas {
		t.Run(fmt.Sprintf("delta=%d", delta), func(t *testing.T) {
			walRebootDamagedTailScenario(t, delta)
		})
	}
}

// (2c) A torn WAL tail still makes the store unopenable.
func TestWALRebootDefect_TornTailReplays(t *testing.T) {
	for _, delta := range walRebootTornDeltas {
		t.Run(fmt.Sprintf("delta=%d", delta), func(t *testing.T) {
			walRebootExpectDefect(t, "TestWALReboot_TornTailReplays", func(tb testing.TB) {
				walRebootDamagedTailScenario(tb, delta)
			})
		})
	}
}

func TestWALRebootDefect_SyncedPrefixSurvivesTornPartialBlockOverwrite(t *testing.T) {
	walRebootExpectDefect(t, "TestWALReboot_SyncedPrefixSurvivesTornPartialBlockOverwrite",
		walRebootTornPartialBlockScenario)
}

// (1b) Acknowledged but unsynced writes: every Put returned nil, then the
// process stops uncleanly with no sync. The node's KV Put returns before
// pebble syncs the WAL (encfs holds the tail in memory), so these records
// are lost today; this is a separate reproduction from (1), which covers
// records past a durability boundary.
func walRebootUnsyncedScenario(t testing.TB) {
	dir := t.TempDir()
	node := walRebootFirstBoot(t, dir)
	walRebootPut(t, node, 0, walRebootRecords)
	crashed := walRebootCrashCopy(t, dir)
	require.NoError(t, node.Close())

	node, err := walRebootUnsealBoot(t, crashed)
	t.Cleanup(func() { _ = node.Close() })
	require.NoError(t, err, "boot completion after unseal")
	walRebootCheck(t, node, 1, walRebootRecords)
}

// walRebootDamageWAL changes the length of the main store's newest WAL by
// delta bytes: a negative delta tears the tail (the trailing encfs block
// loses bytes), a positive one zero-extends it, both of which an unclean
// power cut can leave behind.
func walRebootDamageWAL(t testing.TB, dataDir string, delta int64) {
	t.Helper()
	logs, err := filepath.Glob(filepath.Join(dataDir, "pebble", "*.log"))
	require.NoError(t, err)
	require.NotEmpty(t, logs)
	w := logs[len(logs)-1]
	fi, err := os.Stat(w)
	require.NoError(t, err)
	require.NoError(t, os.Truncate(w, fi.Size()+delta))
}

// walRebootZeroExtendDeltas zero-extend the WAL tail: go-qrdb v0.58.6-alpha
// replays these.
var walRebootZeroExtendDeltas = []int64{1, 4096}

// walRebootTornDeltas tear the WAL tail: encfs still refuses to open the
// store ("block authentication failed: synced frame").
var walRebootTornDeltas = []int64{-1, -100}

// (2c) A torn or zero-extended WAL tail must not make the store
// unopenable: a durable prefix (run 0, synced by a clean Close and a
// reboot, then read back) is followed by an unsynced tail (run 1) whose full
// encfs blocks reach disk, the crash copy's newest WAL is damaged, and the
// replay must boot with all of run 0 and a gap-free prefix of run 1. encfs
// authenticates up to 4096 plaintext bytes per block, so a damaged trailing
// block may drop several tail records. On the board this is the exact error.
func walRebootDamagedTailScenario(t testing.TB, delta int64) {
	dir := t.TempDir()
	node := walRebootFirstBoot(t, dir)
	node = walRebootSyncedPut(t, node, dir, 0, walRebootRecords)
	// The durable prefix is the records read back after the synced reboot.
	walRebootCheck(t, node, 1, walRebootRecords)

	walRebootPut(t, node, 1, walRebootTailRecords)
	crashed := walRebootCrashCopy(t, dir)
	require.NoError(t, node.Close())
	require.Greater(t, walRebootNewestWALSize(t, crashed), int64(133+2*4124),
		"the crash copy's WAL must hold encfs blocks for the damage to land in")
	walRebootDamageWAL(t, crashed, delta)

	node, err := walRebootUnsealBoot(t, crashed)
	t.Cleanup(func() { _ = node.Close() })
	require.NoError(t, err, "boot completion after unseal with a damaged WAL tail")
	walRebootCheck(t, node, 1, walRebootRecords)
	walRebootSurvivingPrefix(t, node, 1, walRebootTailRecords)
}

// walRebootTailRecords spans several 32 KiB pebble log blocks, so full encfs
// blocks of the unsynced tail reach disk before the crash copy.
const walRebootTailRecords = 512

// walRebootNewestWALSize is the on-disk size of the main store's newest WAL.
func walRebootNewestWALSize(t testing.TB, dataDir string) int64 {
	t.Helper()
	logs, err := filepath.Glob(filepath.Join(dataDir, "pebble", "*.log"))
	require.NoError(t, err)
	require.NotEmpty(t, logs)
	fi, err := os.Stat(logs[len(logs)-1])
	require.NoError(t, err)
	return fi.Size()
}

// walRebootSurvivingPrefix requires the records of run that replayed to be a
// prefix of the written order with the written values, and returns its length.
func walRebootSurvivingPrefix(t testing.TB, node *qrdbnode.Node, run, n int) int {
	t.Helper()
	b := walRebootBackend(node)
	survived, lost := 0, false
	for i := 0; i < n; i++ {
		k, want := walRebootRecord(run, i)
		got, err := b.Get(context.Background(), k)
		if errors.Is(err, qrdbstorage.ErrNotFound) {
			lost = true
			continue
		}
		require.NoError(t, err, "record %s: only a missing record counts as a lost tail record", k)
		require.False(t, lost, "record %s replayed after an earlier record was lost", k)
		require.Equal(t, want, got, "record %s", k)
		survived++
	}
	return survived
}

// newWALRebootTestKEK returns an unsealed in-memory barrier whose root key wraps encfs file keys.
func newWALRebootTestKEK(t testing.TB) *qrdbsdk.StorageBarrier {
	t.Helper()
	ctx := context.Background()
	strategy, err := qrdbsdk.NewSoftwareStrategy(ctx, []byte("wal-reboot-repro-passphrase"))
	require.NoError(t, err)
	barrier, err := qrdbsdk.NewStorageBarrier(slog.New(slog.DiscardHandler), qrdbsdk.NewMemoryBackend(),
		qrdbsdk.BarrierConfig{PreferenceOrder: []qrdbsdk.StrategyID{strategy.ID()}, RootKeyPath: "wal-reboot-repro/root"},
		strategy)
	require.NoError(t, err)
	t.Cleanup(func() { _ = barrier.Close() })
	creds, err := qrdbsdk.NewCredentials(ctx, []byte("wal-reboot-repro-passphrase"))
	require.NoError(t, err)
	require.NoError(t, barrier.Initialize(ctx, creds))
	return barrier
}

func walRebootOpenEncryptedStore(t testing.TB, dir string, kek *qrdbsdk.StorageBarrier) (*sdkstorage.PebbleStorage, error) {
	t.Helper()
	cfg := sdkstorage.TestPebbleConfig(dir)
	cfg.SyncWrites = true
	cfg.FS = sdkstorage.EncryptedPebbleConfig(dir, kek).FS
	return sdkstorage.NewPebbleStorage(cfg)
}

func walRebootReadWAL(t testing.TB, dir string) (string, []byte) {
	t.Helper()
	logs, err := filepath.Glob(filepath.Join(dir, "*.log"))
	require.NoError(t, err)
	require.Len(t, logs, 1)
	b, err := os.ReadFile(logs[0])
	require.NoError(t, err)
	return logs[0], b
}

// (2d) A synced write leaves a partial encfs block on disk; the next synced
// write rewrites that same block in place with a fresh nonce. A power cut
// that persists only part of the rewrite must not lose the records the first
// Sync made durable.
func walRebootTornPartialBlockScenario(t testing.TB) {
	dir := t.TempDir()
	kek := newWALRebootTestKEK(t)
	store, err := walRebootOpenEncryptedStore(t, dir, kek)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	const synced, more = 4, 4
	for i := 0; i < synced; i++ {
		k, v := walRebootRecord(0, i)
		require.NoError(t, store.Set([]byte(k), v))
	}
	_, first := walRebootReadWAL(t, dir)
	for i := synced; i < synced+more; i++ {
		k, v := walRebootRecord(0, i)
		require.NoError(t, store.Set([]byte(k), v))
	}
	walPath, second := walRebootReadWAL(t, dir)
	require.Greater(t, len(second), len(first), "the second Sync must extend the WAL")
	require.Less(t, len(second)-len(first), 4096, "both Syncs must land in the same partial block")

	crashed := walRebootCrashCopy(t, dir)
	require.NoError(t, store.Close())
	// The rewrite reached disk up to split; the rest of the block is still the first Sync's.
	split := len(first) - 100
	torn := append(append([]byte(nil), second[:split]...), first[split:]...)
	require.NoError(t, os.WriteFile(filepath.Join(crashed, filepath.Base(walPath)), torn, 0o600))

	reopened, err := walRebootOpenEncryptedStore(t, crashed, kek)
	require.NoError(t, err, "replay after a torn overwrite of the synced partial block")
	t.Cleanup(func() { _ = reopened.Close() })
	for i := 0; i < synced; i++ {
		k, want := walRebootRecord(0, i)
		got, err := reopened.Get([]byte(k))
		require.NoError(t, err, "synced record %s", k)
		require.Equal(t, want, got, "synced record %s", k)
	}
}
