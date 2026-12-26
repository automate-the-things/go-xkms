package continuous

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var historyStart = time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)

// historyVerdict is acme's dev-1's i-th verdict.
func historyVerdict(i int) Verdict {
	return Verdict{Tenant: "acme", DeviceID: "dev-1", Verified: true, At: historyStart.Add(time.Duration(i) * time.Second)}
}

func saveHistory(t *testing.T, store *Store, from, to int) {
	t.Helper()
	for i := from; i < to; i++ {
		if err := store.SaveVerdict(context.Background(), historyVerdict(i)); err != nil {
			t.Fatalf("SaveVerdict %d: %v", i, err)
		}
	}
}

// pageHistory follows the cursors from req to the last page and returns the
// index of each verdict in the order read. between runs after each page.
func pageHistory(t *testing.T, store *Store, req ListVerdictsRequest, between func(page int)) (indexes, sizes []int) {
	t.Helper()
	for page := 0; ; page++ {
		if page > 1000 {
			t.Fatal("the listing does not end")
		}
		got, err := store.ListVerdictsNewestFirst(context.Background(), "acme", &req)
		if err != nil {
			t.Fatalf("page %d: %v", page, err)
		}
		for _, v := range got.Verdicts {
			indexes = append(indexes, int(v.At.Sub(historyStart)/time.Second))
		}
		sizes = append(sizes, len(got.Verdicts))
		if got.NextCursor == "" {
			return indexes, sizes
		}
		req.Cursor = got.NextCursor
		if between != nil {
			between(page)
		}
	}
}

// descending returns n-1 down to 0.
func descending(n int) []int {
	want := make([]int, n)
	for i := range want {
		want[i] = n - 1 - i
	}
	return want
}

func TestListVerdictsNewestFirst_PagesAreCompleteAndInOrder(t *testing.T) {
	for _, tc := range []struct {
		name  string
		saved int
		limit int
		sizes []int
	}{
		{"last page short", 7, 3, []int{3, 3, 1}},
		{"last page full", 6, 3, []int{3, 3}},
		{"one page", 2, 3, []int{2}},
		{"one verdict a page", 3, 1, []int{1, 1, 1}},
		{"default size", DefaultVerdictPageSize + 1, 0, []int{DefaultVerdictPageSize, 1}},
		{"size capped", MaxVerdictPageSize + 1, MaxVerdictPageSize * 2, []int{MaxVerdictPageSize, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestStore(t)
			saveHistory(t, store, 0, tc.saved)
			got, sizes := pageHistory(t, store, ListVerdictsRequest{DeviceID: "dev-1", Limit: tc.limit}, nil)
			if !slices.Equal(got, descending(tc.saved)) {
				t.Fatalf("verdicts read %v, want newest first with none missing or repeated", got)
			}
			if !slices.Equal(sizes, tc.sizes) {
				t.Fatalf("page sizes %v, want %v", sizes, tc.sizes)
			}
		})
	}
}

// Verdicts saved between two pages move no older verdict onto another page:
// the listing under way repeats none and misses none, and the next listing
// starts with the new ones.
func TestListVerdictsNewestFirst_VerdictArrivesBetweenPages(t *testing.T) {
	const saved = 7
	store := newTestStore(t)
	saveHistory(t, store, 0, saved)
	total := saved
	got, _ := pageHistory(t, store, ListVerdictsRequest{DeviceID: "dev-1", Limit: 2}, func(page int) {
		saveHistory(t, store, total, total+page+1)
		total += page + 1
	})
	if !slices.Equal(got, descending(saved)) {
		t.Fatalf("verdicts read %v, want %v", got, descending(saved))
	}
	if total == saved {
		t.Fatal("no verdict arrived between pages")
	}
	again, _ := pageHistory(t, store, ListVerdictsRequest{DeviceID: "dev-1", Limit: 2}, nil)
	if !slices.Equal(again, descending(total)) {
		t.Fatalf("next listing read %v, want %v", again, descending(total))
	}
}

// Verdicts whose head update failed are part of the history: they are listed,
// across a page boundary on either side of the head too.
func TestListVerdictsNewestFirst_ListsVerdictsPastTheHead(t *testing.T) {
	store := newTestStore(t)
	saveHistory(t, store, 0, 3)
	faults := &headFaultRecords{verdictRecords: store.records, failHead: true}
	store.records = faults
	var err error
	for i := 3; i < 8; i++ {
		var se *StoreError
		if err = store.SaveVerdict(context.Background(), historyVerdict(i)); !errors.As(err, &se) {
			t.Fatalf("SaveVerdict %d with head writes rejected = %v, want a *StoreError", i, err)
		}
	}
	stored, err := store.ListVerdicts(context.Background(), "acme", "dev-1")
	if err != nil || len(stored) <= 3 {
		t.Fatalf("ListVerdicts = %d verdicts, %v; want some past the head", len(stored), err)
	}
	want := make([]int, 0, len(stored))
	for _, v := range slices.Backward(stored) {
		want = append(want, int(v.At.Sub(historyStart)/time.Second))
	}
	for limit := 1; limit <= len(stored)+1; limit++ {
		got, _ := pageHistory(t, store, ListVerdictsRequest{DeviceID: "dev-1", Limit: limit}, nil)
		if !slices.Equal(got, want) {
			t.Fatalf("limit %d read %v, want %v", limit, got, want)
		}
	}
}

// A listing issues only cursors that name a verdict of the history, so one
// past its end is refused, never read as the first page. The end includes the
// verdicts past the head.
func TestListVerdictsNewestFirst_RefusesCursorPastTheHistory(t *testing.T) {
	store := newTestStore(t)
	saveHistory(t, store, 0, 3)
	list := func(cursor string) (*ListVerdictsResponse, error) {
		return store.ListVerdictsNewestFirst(context.Background(), "acme", &ListVerdictsRequest{DeviceID: "dev-1", Cursor: cursor})
	}
	refused := func(cursor string) {
		t.Helper()
		var input *InputError
		if got, err := list(cursor); !errors.As(err, &input) || input.Field != "cursor" {
			t.Fatalf("cursor %q = %+v, %v; want an *InputError on cursor", cursor, got, err)
		}
	}
	refused("4")
	refused("9999")
	refused("18446744073709551615")

	store.records = &headFaultRecords{verdictRecords: store.records, failHead: true}
	var se *StoreError
	if err := store.SaveVerdict(context.Background(), historyVerdict(3)); !errors.As(err, &se) || !se.Stored {
		t.Fatalf("SaveVerdict with head writes rejected = %v, want a stored *StoreError", err)
	}
	// Sequence 4 lies past the head and is part of the history now.
	if got, err := list("4"); err != nil || len(got.Verdicts) != 3 || got.NextCursor != "" {
		t.Fatalf("cursor at the verdict past the head = %+v, %v; want the three before it", got, err)
	}
	refused("5")
}

// A device whose head is stored but whose first verdict is not has no
// verdict: it answers every well-formed cursor like an unknown device.
func TestListVerdictsNewestFirst_NoVerdictAnswersEveryCursorAlike(t *testing.T) {
	store := newTestStore(t)
	prefix, err := devicePrefix("acme", "dev-1")
	if err != nil {
		t.Fatalf("devicePrefix: %v", err)
	}
	if _, err := store.records.SaveIfAbsent(context.Background(), &verdictEntity{Key: headKey(prefix)}); err != nil {
		t.Fatalf("save the empty head: %v", err)
	}
	for _, device := range []string{"dev-1", "no-such-device"} {
		for _, cursor := range []string{"", "1", "2", "9999"} {
			got, err := store.ListVerdictsNewestFirst(context.Background(), "acme", &ListVerdictsRequest{DeviceID: device, Cursor: cursor})
			if err != nil || got.Verdicts == nil || len(got.Verdicts) != 0 || got.NextCursor != "" {
				t.Fatalf("%s at %q = %+v, %v; want one empty page", device, cursor, got, err)
			}
		}
	}
}

// A page costs its own records, not the device's history.
func TestListVerdictsNewestFirst_ReadsBoundedRecords(t *testing.T) {
	store := newTestStore(t)
	saveHistory(t, store, 0, 200)
	counter := &countingRecords{verdictRecords: store.records}
	store.records = counter
	first, err := store.ListVerdictsNewestFirst(context.Background(), "acme", &ListVerdictsRequest{DeviceID: "dev-1", Limit: 10})
	if err != nil {
		t.Fatalf("first page: %v", err)
	}
	// The head, the page, and the one probe past the head.
	if counter.reads > 12 {
		t.Fatalf("first page read %d records, want at most 12", counter.reads)
	}
	counter.reads = 0
	if _, err := store.ListVerdictsNewestFirst(context.Background(), "acme", &ListVerdictsRequest{DeviceID: "dev-1", Limit: 10, Cursor: first.NextCursor}); err != nil {
		t.Fatalf("second page: %v", err)
	}
	if counter.reads > 11 {
		t.Fatalf("second page read %d records, want at most 11", counter.reads)
	}
}

// Another tenant's listing of a device that exists here is the answer it gets
// for a device that exists nowhere, with a cursor taken from here too.
func TestListVerdictsNewestFirst_OtherTenantReadsNothing(t *testing.T) {
	store := newTestStore(t)
	saveHistory(t, store, 0, 5)
	ctx := context.Background()
	own, err := store.ListVerdictsNewestFirst(ctx, "acme", &ListVerdictsRequest{DeviceID: "dev-1", Limit: 2})
	if err != nil || len(own.Verdicts) != 2 || own.NextCursor == "" {
		t.Fatalf("own page = %+v, %v; want two verdicts and a cursor", own, err)
	}
	for _, cursor := range []string{"", own.NextCursor, "9999"} {
		for _, device := range []string{"dev-1", "no-such-device"} {
			got, err := store.ListVerdictsNewestFirst(ctx, "globex", &ListVerdictsRequest{DeviceID: device, Cursor: cursor})
			if err != nil || got.Verdicts == nil || len(got.Verdicts) != 0 || got.NextCursor != "" {
				t.Fatalf("globex reading %s at %q = %+v, %v; want one empty page", device, cursor, got, err)
			}
		}
	}
}

func TestListVerdictsNewestFirst_RefusesUnusableRequests(t *testing.T) {
	store := newTestStore(t)
	saveHistory(t, store, 0, 2)
	if _, err := store.ListVerdictsNewestFirst(context.Background(), "acme", nil); !errors.Is(err, ErrNilRequest) {
		t.Fatalf("nil request = %v, want ErrNilRequest", err)
	}
	for _, tc := range []struct {
		name, tenant, field string
		req                 ListVerdictsRequest
	}{
		{"negative limit", "acme", "limit", ListVerdictsRequest{DeviceID: "dev-1", Limit: -1}},
		{"cursor is no number", "acme", "cursor", ListVerdictsRequest{DeviceID: "dev-1", Cursor: "dev-1"}},
		{"cursor is negative", "acme", "cursor", ListVerdictsRequest{DeviceID: "dev-1", Cursor: "-1"}},
		{"cursor is zero", "acme", "cursor", ListVerdictsRequest{DeviceID: "dev-1", Cursor: "0"}},
		{"cursor overflows", "acme", "cursor", ListVerdictsRequest{DeviceID: "dev-1", Cursor: strings.Repeat("9", 21)}},
		{"no device", "acme", "device ID", ListVerdictsRequest{}},
		{"device names a path", "acme", "device ID", ListVerdictsRequest{DeviceID: "dev-1/v"}},
		{"no tenant", "", "tenant", ListVerdictsRequest{DeviceID: "dev-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var input *InputError
			if got, err := store.ListVerdictsNewestFirst(context.Background(), tc.tenant, &tc.req); !errors.As(err, &input) || input.Field != tc.field {
				t.Fatalf("= %+v, %v; want an *InputError on %s", got, err, tc.field)
			}
		})
	}
}

// readFaultRecords fails the read of every key that ends in suffix.
type readFaultRecords struct {
	verdictRecords
	suffix string
}

var errInjectedRead = errors.New("injected read failure")

func (r *readFaultRecords) GetByNaturalKey(ctx context.Context, key string) (*verdictEntity, error) {
	if strings.HasSuffix(key, r.suffix) {
		return nil, errInjectedRead
	}
	return r.verdictRecords.GetByNaturalKey(ctx, key)
}

// A read that fails is an error, never a shorter history.
func TestListVerdictsNewestFirst_ReadFailureIsAnError(t *testing.T) {
	for name, suffix := range map[string]string{
		"head": "head", "a verdict of the page": verdictKey("", 2), "the probe past the head": verdictKey("", 4),
	} {
		t.Run(name, func(t *testing.T) {
			store := newTestStore(t)
			saveHistory(t, store, 0, 3)
			store.records = &readFaultRecords{verdictRecords: store.records, suffix: suffix}
			var se *StoreError
			got, err := store.ListVerdictsNewestFirst(context.Background(), "acme", &ListVerdictsRequest{DeviceID: "dev-1"})
			if !errors.As(err, &se) || !errors.Is(err, errInjectedRead) {
				t.Fatalf("= %+v, %v; want a *StoreError over the injected failure", got, err)
			}
		})
	}
}
