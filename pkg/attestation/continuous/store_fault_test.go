package continuous

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// headFaultRecords fails every head write while failHead is set.
type headFaultRecords struct {
	verdictRecords
	failHead bool
}

var errInjectedHead = errors.New("injected head write failure")

func (r *headFaultRecords) SaveIfAbsent(ctx context.Context, e *verdictEntity) (bool, error) {
	if r.failHead && strings.HasSuffix(e.Key, "head") {
		return false, errInjectedHead
	}
	return r.verdictRecords.SaveIfAbsent(ctx, e)
}

func (r *headFaultRecords) CompareAndSwap(ctx context.Context, expected, next *verdictEntity) (bool, error) {
	if r.failHead && strings.HasSuffix(next.Key, "head") {
		return false, errInjectedHead
	}
	return r.verdictRecords.CompareAndSwap(ctx, expected, next)
}

func TestStore_SaveRecoversAfterFailedHeadUpdates(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 11, 30, 1, 0, 0, 0, time.UTC)
	save := func(i int) error {
		return store.SaveVerdict(ctx, Verdict{Tenant: "acme", DeviceID: "dev-1", Verified: true,
			At: at.Add(time.Duration(i) * time.Second)})
	}
	if err := save(0); err != nil {
		t.Fatalf("SaveVerdict 0: %v", err)
	}

	faults := &headFaultRecords{verdictRecords: store.records, failHead: true}
	store.records = faults
	const failed = maxSequenceAttempts
	for i := 1; i <= failed; i++ {
		if err := save(i); !errors.Is(err, errInjectedHead) {
			t.Fatalf("SaveVerdict %d with head writes rejected: %v, want the injected error", i, err)
		}
	}

	faults.failHead = false
	if err := save(failed + 1); err != nil {
		t.Fatalf("SaveVerdict after head writes restored: %v", err)
	}
	latest, err := store.LatestVerdict(ctx, "acme", "dev-1")
	if err != nil {
		t.Fatalf("LatestVerdict: %v", err)
	}
	if want := at.Add(time.Duration(failed+1) * time.Second); !latest.At.Equal(want) {
		t.Fatalf("latest at %v, want %v", latest.At, want)
	}
	all, err := store.ListVerdicts(ctx, "acme", "dev-1")
	if err != nil {
		t.Fatalf("ListVerdicts: %v", err)
	}
	if len(all) < 2 || !all[0].At.Equal(at) || !all[len(all)-1].At.Equal(latest.At) {
		t.Fatalf("ListVerdicts: %d verdicts, want the first and the restored save at the ends", len(all))
	}
	for i := 1; i < len(all); i++ {
		if !all[i].At.After(all[i-1].At) {
			t.Fatalf("verdict %d at %v is not after verdict %d at %v", i, all[i].At, i-1, all[i-1].At)
		}
	}
}

// TestEngine_StoredVerdictIsPublishedWhenTheHeadWriteFails: a verdict whose
// record is written is published even when the head update fails, so a
// later save that reconciles the head over it never hides it from
// subscribers (Codex P1 on #2111, store.go:119).
func TestEngine_StoredVerdictIsPublishedWhenTheHeadWriteFails(t *testing.T) {
	w := newWorld(t)
	store := newTestStore(t)
	// The device's head exists before its first record; fail its update,
	// not its creation.
	if err := store.SaveVerdict(context.Background(), Verdict{Tenant: w.tenant, DeviceID: "dev-1", At: time.Unix(1, 0)}); err != nil {
		t.Fatalf("SaveVerdict: %v", err)
	}
	store.records = &headFaultRecords{verdictRecords: store.records, failHead: true}
	pub := newRecordingPublisher(1)
	engine := newEngine(t, w, Config{Store: store, Publishers: []Publisher{pub}})
	v, err := engine.Reattest(context.Background(), w.tenant, "dev-1")
	if !errors.Is(err, errInjectedHead) {
		t.Fatalf("Reattest = %v, want the injected head failure", err)
	}
	published := pub.all()
	if len(published) != 1 || published[0].At != v.At {
		t.Fatalf("published %+v, want the stored verdict %+v", published, v)
	}
}

var errInjectedSave = errors.New("injected verdict save failure")

// deviceFaultRecords fails every verdict write for one device.
type deviceFaultRecords struct {
	verdictRecords
	failDevice string
}

func (r *deviceFaultRecords) SaveIfAbsent(ctx context.Context, e *verdictEntity) (bool, error) {
	if e.Verdict.DeviceID == r.failDevice {
		return false, errInjectedSave
	}
	return r.verdictRecords.SaveIfAbsent(ctx, e)
}

func TestPass_VisitsRemainingDevicesAfterStoreError(t *testing.T) {
	w := newWorld(t)
	store := newTestStore(t)
	store.records = &deviceFaultRecords{verdictRecords: store.records, failDevice: "dev-a"}
	engine := newEngine(t, w, Config{
		Store:     store,
		Inventory: staticInventory{"acme": {"dev-a", "dev-b"}},
		Interval:  time.Minute,
	})
	ctx := context.Background()
	err := engine.Pass(ctx)
	if !errors.Is(err, errInjectedSave) {
		t.Fatalf("Pass = %v, want the injected store failure among its errors", err)
	}
	if v, err := store.LatestVerdict(ctx, "acme", "dev-b"); err != nil || !v.Verified {
		t.Fatalf("dev-b = %+v, %v; want verified after dev-a's store failure", v, err)
	}
}

func TestStore_SaveAdvancesHeadOverOrphanedSequences(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 11, 30, 2, 0, 0, 0, time.UTC)
	verdict := func(i int) Verdict {
		return Verdict{Tenant: "acme", DeviceID: "dev-1", Verified: true, At: at.Add(time.Duration(i) * time.Second)}
	}
	if err := store.SaveVerdict(ctx, verdict(0)); err != nil {
		t.Fatalf("SaveVerdict 0: %v", err)
	}
	prefix, err := devicePrefix("acme", "dev-1")
	if err != nil {
		t.Fatalf("devicePrefix: %v", err)
	}
	const orphans = maxSequenceAttempts
	for i := 1; i <= orphans; i++ {
		seq := uint64(i + 1)
		e := &verdictEntity{Key: verdictKey(prefix, seq), Device: prefix, Verdict: verdict(i), Seq: seq}
		if stored, err := store.records.SaveIfAbsent(ctx, e); err != nil || !stored {
			t.Fatalf("plant orphan %d: stored %v, %v", seq, stored, err)
		}
	}

	if err := store.SaveVerdict(ctx, verdict(orphans+1)); err != nil {
		t.Fatalf("SaveVerdict after %d orphaned sequences: %v", orphans, err)
	}
	all, err := store.ListVerdicts(ctx, "acme", "dev-1")
	if err != nil {
		t.Fatalf("ListVerdicts: %v", err)
	}
	if len(all) != orphans+2 {
		t.Fatalf("ListVerdicts: %d verdicts, want %d", len(all), orphans+2)
	}
	for i, v := range all {
		if want := verdict(i).At; !v.At.Equal(want) {
			t.Fatalf("verdict %d at %v, want %v", i, v.At, want)
		}
	}
}

// TestStore_FailedHeadUpdateIsReadableWithoutAnotherSave: a verdict whose
// head update failed is part of the history (Stored), so once storage
// recovers the very next read returns it, with no further save.
func TestStore_FailedHeadUpdateIsReadableWithoutAnotherSave(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	save := func(i int) error {
		return store.SaveVerdict(ctx, Verdict{Tenant: "acme", DeviceID: "dev-1", Verified: true,
			At: at.Add(time.Duration(i) * time.Second)})
	}
	if err := save(0); err != nil {
		t.Fatalf("SaveVerdict 0: %v", err)
	}
	faults := &headFaultRecords{verdictRecords: store.records, failHead: true}
	store.records = faults
	var se *StoreError
	if err := save(1); !errors.As(err, &se) || !se.Stored {
		t.Fatalf("SaveVerdict 1 with the head write rejected = %v, want a Stored *StoreError", err)
	}
	faults.failHead = false

	want := at.Add(time.Second)
	latest, err := store.LatestVerdict(ctx, "acme", "dev-1")
	if err != nil || !latest.At.Equal(want) {
		t.Fatalf("LatestVerdict = %+v, %v; want the verdict at %v", latest, err, want)
	}
	all, err := store.ListVerdicts(ctx, "acme", "dev-1")
	if err != nil || len(all) != 2 || !all[1].At.Equal(want) {
		t.Fatalf("ListVerdicts = %+v, %v; want both verdicts", all, err)
	}
	page, err := store.ListVerdictsPage(ctx, "acme", "dev-1", 0, 0)
	if err != nil || page.Total != 2 || len(page.Verdicts) != 2 || !page.Verdicts[1].At.Equal(want) {
		t.Fatalf("ListVerdictsPage = %+v, %v; want both verdicts, total 2", page, err)
	}
}
