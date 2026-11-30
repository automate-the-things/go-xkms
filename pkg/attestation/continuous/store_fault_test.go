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
	if len(all) != failed+2 {
		t.Fatalf("ListVerdicts: %d verdicts, want %d", len(all), failed+2)
	}
	for i, v := range all {
		if want := at.Add(time.Duration(i) * time.Second); !v.At.Equal(want) {
			t.Fatalf("verdict %d at %v, want %v", i, v.At, want)
		}
	}
}
