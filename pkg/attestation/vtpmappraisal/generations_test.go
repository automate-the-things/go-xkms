// Copyright (c) 2026 Jeremy Hahn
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

package vtpmappraisal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

func newGenerationRecords(t *testing.T, daos *qrdbsdk.DAOFactory) *GenerationRecords {
	t.Helper()
	r, err := NewGenerationRecords(daos)
	if err != nil {
		t.Fatalf("NewGenerationRecords: %v", err)
	}
	return r
}

// testVM is testVMID of testTenant on the host whose EK digest is all ones.
func testVM() VMRef {
	vm := VMRef{Tenant: testTenant, VMID: testVMID}
	for i := range vm.HostEKDigest {
		vm.HostEKDigest[i] = 1
	}
	return vm
}

func mustRecord(t *testing.T, r *GenerationRecords, vm VMRef, generation uint64) {
	t.Helper()
	if err := r.Record(context.Background(), vm, generation); err != nil {
		t.Fatalf("Record(%+v, %d): %v", vm, generation, err)
	}
}

// wantGeneration requires r to hold want for vm; zero means no record.
func wantGeneration(t *testing.T, r *GenerationRecords, vm VMRef, want uint64) {
	t.Helper()
	got, found, err := r.Generation(context.Background(), vm)
	if err != nil {
		t.Fatalf("Generation(%+v): %v", vm, err)
	}
	if got != want || found != (want != 0) {
		t.Fatalf("Generation(%+v) = %d, %v, want %d", vm, got, found, want)
	}
}

// interleaved is a records DAO that runs afterRead between a read and the
// write judged on it.
type interleaved struct {
	qrdbsdk.GenericDAO[*generationEntity]
	afterRead func()
}

func (d *interleaved) GetByNaturalKey(ctx context.Context, key string) (*generationEntity, error) {
	e, err := d.GenericDAO.GetByNaturalKey(ctx, key)
	d.afterRead()
	return e, err
}

// submitted is a records DAO that counts the writes Record submits and runs
// afterWrite after each.
type submitted struct {
	qrdbsdk.GenericDAO[*generationEntity]
	n          int
	afterWrite func()
}

func (d *submitted) SaveIfAbsent(ctx context.Context, e *generationEntity) (bool, error) {
	d.n++
	defer d.afterWrite()
	return d.GenericDAO.SaveIfAbsent(ctx, e)
}

func (d *submitted) CompareAndSwap(ctx context.Context, expected, next *generationEntity) (bool, error) {
	d.n++
	defer d.afterWrite()
	return d.GenericDAO.CompareAndSwap(ctx, expected, next)
}

var errStoreDown = errors.New("store down")

// failing is a records DAO whose named operation fails.
type failing struct {
	qrdbsdk.GenericDAO[*generationEntity]
	op string
}

func (d *failing) GetByNaturalKey(ctx context.Context, key string) (*generationEntity, error) {
	if d.op == "read" {
		return nil, errStoreDown
	}
	return d.GenericDAO.GetByNaturalKey(ctx, key)
}

func (d *failing) SaveIfAbsent(ctx context.Context, e *generationEntity) (bool, error) {
	if d.op == "create" {
		return false, errStoreDown
	}
	return d.GenericDAO.SaveIfAbsent(ctx, e)
}

func (d *failing) CompareAndSwap(ctx context.Context, expected, next *generationEntity) (bool, error) {
	if d.op == "swap" {
		return false, errStoreDown
	}
	return d.GenericDAO.CompareAndSwap(ctx, expected, next)
}

func (d *failing) DeleteIfMatch(ctx context.Context, e *generationEntity) (bool, error) {
	if d.op == "delete" {
		return false, errStoreDown
	}
	return d.GenericDAO.DeleteIfMatch(ctx, e)
}

func TestGenerations_RecordThenRead(t *testing.T) {
	daos := testutil.NewMemoryDAOFactory()
	writer := newGenerationRecords(t, daos)
	// Another member of the cluster reads what the vTPM's host wrote.
	reader := newGenerationRecords(t, daos)
	for _, generation := range []uint64{1, 2, 2, 7} {
		mustRecord(t, writer, testVM(), generation)
		wantGeneration(t, reader, testVM(), generation)
	}
}

func TestGenerations_UnknownVMIsNotFound(t *testing.T) {
	r := newGenerationRecords(t, testutil.NewMemoryDAOFactory())
	wantGeneration(t, r, testVM(), 0)
	mustRecord(t, r, testVM(), 3)
	other := testVM()
	other.VMID = "vm-2"
	wantGeneration(t, r, other, 0)
}

func TestGenerations_SameIDOnAnotherHostIsAnotherVM(t *testing.T) {
	r := newGenerationRecords(t, testutil.NewMemoryDAOFactory())
	other := testVM()
	other.HostEKDigest[31] = 2
	mustRecord(t, r, testVM(), 9)
	wantGeneration(t, r, other, 0)
	// Its first start is no rollback of the other host's VM.
	mustRecord(t, r, other, 1)
	wantGeneration(t, r, testVM(), 9)
	wantGeneration(t, r, other, 1)
}

func TestGenerations_AnotherTenantReadsNothing(t *testing.T) {
	r := newGenerationRecords(t, testutil.NewMemoryDAOFactory())
	mustRecord(t, r, testVM(), 9)
	for _, tenant := range []string{"globex", scope.SystemTenant} {
		other := testVM()
		other.Tenant = tenant
		wantGeneration(t, r, other, 0)
		if err := r.Forget(context.Background(), other); err != nil {
			t.Fatalf("Forget as %s: %v", tenant, err)
		}
		mustRecord(t, r, other, 1)
	}
	wantGeneration(t, r, testVM(), 9)
}

func TestGenerations_LowerGenerationRefused(t *testing.T) {
	r := newGenerationRecords(t, testutil.NewMemoryDAOFactory())
	mustRecord(t, r, testVM(), 5)
	if err := r.Record(context.Background(), testVM(), 4); !errors.Is(err, ErrGenerationRollback) {
		t.Fatalf("Record of a lower generation = %v, want %v", err, ErrGenerationRollback)
	}
	wantGeneration(t, r, testVM(), 5)
}

func TestGenerations_ConcurrentRecordsKeepTheHighest(t *testing.T) {
	const highest = 32
	daos := testutil.NewMemoryDAOFactory()
	errs := make([]error, highest)
	var wg sync.WaitGroup
	for i := range errs {
		r := newGenerationRecords(t, daos)
		wg.Go(func() { errs[i] = r.Record(context.Background(), testVM(), uint64(i)+1) })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil && !errors.Is(err, ErrGenerationRollback) {
			t.Errorf("Record(%d) = %v", i+1, err)
		}
	}
	if errs[highest-1] != nil {
		t.Errorf("Record of the highest generation = %v", errs[highest-1])
	}
	wantGeneration(t, newGenerationRecords(t, daos), testVM(), highest)
}

// A higher generation written between a Record's read and its write stays:
// the write is refused by the store and judged again, on the first record
// and on a later one.
func TestGenerations_RecordLosingToAHigherOneIsRefused(t *testing.T) {
	for name, before := range map[string]uint64{"first record": 0, "later record": 3} {
		t.Run(name, func(t *testing.T) {
			daos := testutil.NewMemoryDAOFactory()
			other, r := newGenerationRecords(t, daos), newGenerationRecords(t, daos)
			if before != 0 {
				mustRecord(t, other, testVM(), before)
			}
			r.records = &interleaved{GenericDAO: r.records, afterRead: func() { mustRecord(t, other, testVM(), 9) }}
			if err := r.Record(context.Background(), testVM(), 5); !errors.Is(err, ErrGenerationRollback) {
				t.Fatalf("Record = %v, want %v", err, ErrGenerationRollback)
			}
			wantGeneration(t, other, testVM(), 9)
		})
	}
}

// A Record that loses to smaller writes is judged again until it wins, and
// one whose context ends while it still loses reports that it wrote nothing.
func TestGenerations_RecordThatNeverWinsFails(t *testing.T) {
	const smaller, high = 200, 1000
	t.Run("the smaller writes stop", func(t *testing.T) {
		daos := testutil.NewMemoryDAOFactory()
		other, r := newGenerationRecords(t, daos), newGenerationRecords(t, daos)
		var n uint64
		r.records = &interleaved{GenericDAO: r.records, afterRead: func() {
			if n < smaller {
				n++
				mustRecord(t, other, testVM(), n)
			}
		}}
		if err := r.Record(context.Background(), testVM(), high); err != nil {
			t.Fatalf("Record: %v", err)
		}
		if n != smaller {
			t.Fatalf("Record lost to %d writes, want %d", n, smaller)
		}
		wantGeneration(t, other, testVM(), high)
	})
	t.Run("the context ends", func(t *testing.T) {
		daos := testutil.NewMemoryDAOFactory()
		other, r := newGenerationRecords(t, daos), newGenerationRecords(t, daos)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var n uint64
		r.records = &interleaved{GenericDAO: r.records, afterRead: func() {
			n++
			mustRecord(t, other, testVM(), n)
			if n == smaller {
				cancel()
			}
		}}
		if err := r.Record(ctx, testVM(), high); !errors.Is(err, ErrGenerationStore) || !errors.Is(err, context.Canceled) {
			t.Fatalf("Record = %v, want %v with %v", err, ErrGenerationStore, context.Canceled)
		}
		wantGeneration(t, other, testVM(), smaller)
	})
}

// A Record whose context has ended reads and writes nothing more: before its
// first read, after the read, and after a write the store refused.
func TestGenerations_RecordStopsWhenItsContextEnds(t *testing.T) {
	for name, c := range map[string]struct {
		before, generation uint64
		endAt              string
		reads, writes      int
		left               uint64
	}{
		"before the read":                        {5, 6, "start", 0, 0, 5},
		"after the read, first record":           {0, 6, "read", 1, 0, 0},
		"after the read, equal generation":       {5, 5, "read", 1, 0, 5},
		"after the read, higher generation":      {5, 6, "read", 1, 0, 5},
		"after a refused write, first record":    {0, 6, "write", 1, 1, 1},
		"after a refused write, a higher record": {2, 6, "write", 1, 1, 3},
	} {
		t.Run(name, func(t *testing.T) {
			daos := testutil.NewMemoryDAOFactory()
			other, r := newGenerationRecords(t, daos), newGenerationRecords(t, daos)
			if c.before != 0 {
				mustRecord(t, other, testVM(), c.before)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.endAt == "start" {
				cancel()
			}
			reads := 0
			writes := &submitted{GenericDAO: r.records, afterWrite: func() {
				if c.endAt == "write" {
					cancel()
				}
			}}
			r.records = &interleaved{GenericDAO: writes, afterRead: func() {
				reads++
				switch c.endAt {
				case "read":
					cancel()
				case "write":
					mustRecord(t, other, testVM(), c.left)
				}
			}}
			if err := r.Record(ctx, testVM(), c.generation); !errors.Is(err, ErrGenerationStore) || !errors.Is(err, context.Canceled) {
				t.Errorf("Record = %v, want %v with %v", err, ErrGenerationStore, context.Canceled)
			}
			if reads != c.reads || writes.n != c.writes {
				t.Errorf("Record made %d reads and %d writes, want %d and %d", reads, writes.n, c.reads, c.writes)
			}
			wantGeneration(t, other, testVM(), c.left)
		})
	}
}

func TestGenerations_ForgetRemovesTheRecord(t *testing.T) {
	r := newGenerationRecords(t, testutil.NewMemoryDAOFactory())
	kept := testVM()
	kept.VMID = "vm-2"
	mustRecord(t, r, testVM(), 5)
	mustRecord(t, r, kept, 4)
	// The second call finds no record and is no error.
	for range 2 {
		if err := r.Forget(context.Background(), testVM()); err != nil {
			t.Fatalf("Forget: %v", err)
		}
		wantGeneration(t, r, testVM(), 0)
	}
	mustRecord(t, r, testVM(), 1)
	wantGeneration(t, r, testVM(), 1)
	wantGeneration(t, r, kept, 4)
}

// What another caller does between Forget's read and its delete is kept: a
// VM that was forgotten and started again keeps its new record, unless that
// has the contents Forget read.
func TestGenerations_ForgetRemovesOnlyWhatItRead(t *testing.T) {
	forget := func(t *testing.T, r *GenerationRecords) {
		t.Helper()
		if err := r.Forget(context.Background(), testVM()); err != nil {
			t.Fatalf("Forget: %v", err)
		}
	}
	for name, c := range map[string]struct {
		between func(t *testing.T, other *GenerationRecords, store *failing)
		want    []error
		left    uint64
	}{
		"forgotten and started again": {func(t *testing.T, other *GenerationRecords, _ *failing) {
			forget(t, other)
			mustRecord(t, other, testVM(), 1)
		}, []error{ErrGenerationStore}, 1},
		"forgotten and started again at the same generation": {func(t *testing.T, other *GenerationRecords, _ *failing) {
			forget(t, other)
			mustRecord(t, other, testVM(), 5)
		}, nil, 0},
		"started once more": {func(t *testing.T, other *GenerationRecords, _ *failing) {
			mustRecord(t, other, testVM(), 6)
		}, []error{ErrGenerationStore}, 6},
		"forgotten": {func(t *testing.T, other *GenerationRecords, _ *failing) {
			forget(t, other)
		}, nil, 0},
		"changed, then the store fails": {func(t *testing.T, other *GenerationRecords, store *failing) {
			mustRecord(t, other, testVM(), 6)
			store.op = "read"
		}, []error{ErrGenerationStore, errStoreDown}, 6},
	} {
		t.Run(name, func(t *testing.T) {
			daos := testutil.NewMemoryDAOFactory()
			other, r := newGenerationRecords(t, daos), newGenerationRecords(t, daos)
			mustRecord(t, other, testVM(), 5)
			store := &failing{GenericDAO: r.records}
			var once sync.Once
			r.records = &interleaved{GenericDAO: store, afterRead: func() {
				once.Do(func() { c.between(t, other, store) })
			}}
			err := r.Forget(context.Background(), testVM())
			if len(c.want) == 0 && err != nil {
				t.Errorf("Forget: %v", err)
			}
			for _, want := range c.want {
				if !errors.Is(err, want) {
					t.Errorf("Forget = %v, want %v", err, want)
				}
			}
			wantGeneration(t, other, testVM(), c.left)
		})
	}
}

func TestGenerations_IncompleteInputRefused(t *testing.T) {
	r := newGenerationRecords(t, testutil.NewMemoryDAOFactory())
	ctx := context.Background()
	if err := r.Record(ctx, testVM(), 0); !errors.Is(err, ErrGenerationInvalid) {
		t.Errorf("Record of generation 0 = %v, want %v", err, ErrGenerationInvalid)
	}
	for name, change := range map[string]func(*VMRef){
		"no tenant":             func(vm *VMRef) { vm.Tenant = "" },
		"tenant with a slash":   func(vm *VMRef) { vm.Tenant = "acme/x" },
		"tenant not valid text": func(vm *VMRef) { vm.Tenant = "acme\xff" },
		"no host EK digest":     func(vm *VMRef) { vm.HostEKDigest = VMRef{}.HostEKDigest },
		"no VM ID":              func(vm *VMRef) { vm.VMID = "" },
		"VM ID not valid text":  func(vm *VMRef) { vm.VMID = "vm-\xff" },
	} {
		t.Run(name, func(t *testing.T) {
			vm := testVM()
			change(&vm)
			if err := r.Record(ctx, vm, 1); !errors.Is(err, ErrGenerationInvalid) {
				t.Errorf("Record = %v, want %v", err, ErrGenerationInvalid)
			}
			if _, found, err := r.Generation(ctx, vm); found || !errors.Is(err, ErrGenerationInvalid) {
				t.Errorf("Generation = %v, %v, want %v", found, err, ErrGenerationInvalid)
			}
			if err := r.Forget(ctx, vm); !errors.Is(err, ErrGenerationInvalid) {
				t.Errorf("Forget = %v, want %v", err, ErrGenerationInvalid)
			}
		})
	}
}

func TestGenerations_StoreFailureIsReported(t *testing.T) {
	ctx := context.Background()
	if _, err := NewGenerationRecords(nil); !errors.Is(err, ErrGenerationStore) || !errors.Is(err, dao.ErrNilFactory) {
		t.Errorf("NewGenerationRecords(nil) = %v, want %v", err, ErrGenerationStore)
	}
	record := func(r *GenerationRecords) error { return r.Record(ctx, testVM(), 5) }
	forget := func(r *GenerationRecords) error { return r.Forget(ctx, testVM()) }
	for name, c := range map[string]struct {
		op     string
		before uint64
		call   func(*GenerationRecords) error
	}{
		"Record read":   {"read", 3, record},
		"Record create": {"create", 0, record},
		"Record swap":   {"swap", 3, record},
		"Forget read":   {"read", 3, forget},
		"Forget delete": {"delete", 3, forget},
		"Generation read": {"read", 3, func(r *GenerationRecords) error {
			_, found, err := r.Generation(ctx, testVM())
			if found {
				t.Error("Generation found a record it could not read")
			}
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			daos := testutil.NewMemoryDAOFactory()
			sound, r := newGenerationRecords(t, daos), newGenerationRecords(t, daos)
			if c.before != 0 {
				mustRecord(t, sound, testVM(), c.before)
			}
			r.records = &failing{GenericDAO: r.records, op: c.op}
			if err := c.call(r); !errors.Is(err, ErrGenerationStore) || !errors.Is(err, errStoreDown) {
				t.Errorf("error = %v, want %v with its cause", err, ErrGenerationStore)
			}
			wantGeneration(t, sound, testVM(), c.before)
		})
	}
}

// storedGeneration returns the one key and value kv holds.
// storedGenerationKey is where format version 1 keeps testVM's record, as a
// literal: a record under another key is lost to every member that looks
// here.
const storedGenerationKey = "vtpm_generations/11969420966035647452"

// openStored returns the records of a store that holds value as testVM's.
func openStored(t *testing.T, value []byte) (*GenerationRecords, *qrdbsdk.MemoryKVStore) {
	t.Helper()
	kv := qrdbsdk.NewMemoryKVStore()
	if err := kv.Put(context.Background(), storedGenerationKey, value); err != nil {
		t.Fatal(err)
	}
	return newGenerationRecords(t, dao.NewStoreFactory(kv)), kv
}

// storedForm returns testVM's record as it is stored, with the given format
// version and with generation as JSON.
func storedForm(t *testing.T, version int, generation string) []byte {
	t.Helper()
	key, err := generationKey(testVM())
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Appendf(nil, `{"id":11969420966035647452,"format_version":%d,"key":%q,"generation":%s}`, version, key, generation)
}

func storedGeneration(t *testing.T, kv *qrdbsdk.MemoryKVStore) (key string, value []byte) {
	t.Helper()
	records := 0
	err := kv.Scan(context.Background(), "", func(k string, v []byte) error {
		records++
		key, value = k, bytes.Clone(v)
		return nil
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if records != 1 {
		t.Fatalf("the store holds %d records, want 1", records)
	}
	return key, value
}

// The stored form is a public surface (docs/release/compatibility.md): the
// golden is written byte for byte under its key and read back from there, and a record of another
// format version, or with no generation, is refused rather than overwritten
// or taken as absent.
func TestGenerations_StoredFormGolden(t *testing.T) {
	ctx := context.Background()
	golden, err := os.ReadFile(filepath.Join("testdata", "stored-format", "vtpm-generation-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	golden = bytes.TrimSpace(golden)

	kv := qrdbsdk.NewMemoryKVStore()
	mustRecord(t, newGenerationRecords(t, dao.NewStoreFactory(kv)), testVM(), 7)
	writtenKey, written := storedGeneration(t, kv)
	if writtenKey != storedGenerationKey {
		t.Errorf("stored key = %q, want %q", writtenKey, storedGenerationKey)
	}
	if !bytes.Equal(written, golden) {
		t.Fatalf("stored record = %s\nwant %s", written, golden)
	}

	open := func(t *testing.T, value []byte) *GenerationRecords {
		t.Helper()
		r, _ := openStored(t, value)
		return r
	}
	wantGeneration(t, open(t, golden), testVM(), 7)

	for name, change := range map[string][2]string{
		"later format version":                  {`"format_version":1`, `"format_version":2`},
		"later format version with a new field": {`"format_version":1`, `"format_version":2,"boots":3`},
		"no format version":                     {`"format_version":1,`, ``},
		"no generation":                         {`"generation":7`, `"generation":0`},
	} {
		t.Run(name, func(t *testing.T) {
			altered := bytes.Replace(golden, []byte(change[0]), []byte(change[1]), 1)
			if bytes.Equal(altered, golden) {
				t.Fatalf("the golden does not hold %s", change[0])
			}
			r := open(t, altered)
			if _, found, err := r.Generation(ctx, testVM()); found || !errors.Is(err, ErrGenerationRecordFormat) {
				t.Errorf("Generation = %v, %v, want %v", found, err, ErrGenerationRecordFormat)
			}
			if err := r.Record(ctx, testVM(), 8); !errors.Is(err, ErrGenerationRecordFormat) {
				t.Errorf("Record = %v, want %v", err, ErrGenerationRecordFormat)
			}
			if err := r.Forget(ctx, testVM()); err != nil {
				t.Errorf("Forget: %v", err)
			}
			wantGeneration(t, r, testVM(), 0)
		})
	}
}

// A record is compared with the store by the bytes it is stored in, so one
// that holds whitespace json.Marshal would not write advances and is
// removed like any other.
func TestGenerations_StoredWhitespaceMatches(t *testing.T) {
	plain := storedForm(t, 1, "7")
	for name, value := range map[string][]byte{
		"space after a comma": bytes.Replace(plain, []byte(`,"generation"`), []byte(`, "generation"`), 1),
		"newline at the end":  append(bytes.Clone(plain), '\n'),
		"space at the start":  append([]byte(" "), plain...),
	} {
		t.Run("Record, "+name, func(t *testing.T) {
			// Record tries again for as long as its context is live.
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r, _ := openStored(t, value)
			if err := r.Record(ctx, testVM(), 8); err != nil {
				t.Errorf("Record: %v", err)
			}
			wantGeneration(t, r, testVM(), 8)
		})
		t.Run("Forget, "+name, func(t *testing.T) {
			r, _ := openStored(t, value)
			if err := r.Forget(context.Background(), testVM()); err != nil {
				t.Errorf("Forget: %v", err)
			}
			wantGeneration(t, r, testVM(), 0)
		})
	}
}

// A record of another format version is refused by Record and removed by
// Forget without its counter being read, and only as it was read.
func TestGenerations_AnotherVersionIsNotDecoded(t *testing.T) {
	ctx := context.Background()
	value := storedForm(t, 2, `"7"`)

	r, kv := openStored(t, value)
	if err := r.Record(ctx, testVM(), 8); !errors.Is(err, ErrGenerationRecordFormat) {
		t.Errorf("Record = %v, want %v", err, ErrGenerationRecordFormat)
	}
	if _, stored := storedGeneration(t, kv); !bytes.Equal(stored, value) {
		t.Errorf("after Record the store holds %s, want %s", stored, value)
	}
	if err := r.Forget(ctx, testVM()); err != nil {
		t.Errorf("Forget: %v", err)
	}
	wantGeneration(t, r, testVM(), 0)

	r, kv = openStored(t, value)
	changed := storedForm(t, 2, `"8"`)
	r.records = &interleaved{GenericDAO: r.records, afterRead: func() {
		if err := kv.Put(ctx, storedGenerationKey, changed); err != nil {
			t.Error(err)
		}
	}}
	if err := r.Forget(ctx, testVM()); !errors.Is(err, ErrGenerationStore) {
		t.Errorf("Forget of a record that changed = %v, want %v", err, ErrGenerationStore)
	}
	if _, stored := storedGeneration(t, kv); !bytes.Equal(stored, changed) {
		t.Errorf("after Forget the store holds %s, want %s", stored, changed)
	}
}

// storeReads is a memory store whose reads a test replaces.
type storeReads struct {
	*qrdbsdk.MemoryKVStore
	get    func(ctx context.Context, key string) ([]byte, error)
	exists func(ctx context.Context, key string) (bool, error)
}

func (s *storeReads) Get(ctx context.Context, key string) ([]byte, error) {
	if s.get != nil {
		return s.get(ctx, key)
	}
	return s.MemoryKVStore.Get(ctx, key)
}

func (s *storeReads) Exists(ctx context.Context, key string) (bool, error) {
	if s.exists != nil {
		return s.exists(ctx, key)
	}
	return s.MemoryKVStore.Exists(ctx, key)
}

// wantRefusedInPlace requires each call for testVM to fail with every error
// of want and to leave value as the one record of kv.
func wantRefusedInPlace(t *testing.T, r *GenerationRecords, kv *qrdbsdk.MemoryKVStore, value []byte, want ...error) {
	t.Helper()
	// Record tries again for as long as its context is live.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, c := range []struct {
		name string
		call func() error
	}{
		{"Generation", func() error {
			_, found, err := r.Generation(ctx, testVM())
			if found {
				t.Error("Generation found a record it must refuse")
			}
			return err
		}},
		{"Record", func() error { return r.Record(ctx, testVM(), 8) }},
		{"Forget", func() error { return r.Forget(ctx, testVM()) }},
	} {
		err := c.call()
		for _, want := range want {
			if !errors.Is(err, want) {
				t.Errorf("%s = %v, want %v", c.name, err, want)
			}
		}
		if ctx.Err() != nil {
			t.Fatalf("%s did not return before its context ended", c.name)
		}
		if key, stored := storedGeneration(t, kv); key != storedGenerationKey || !bytes.Equal(stored, value) {
			t.Fatalf("after %s the store holds %q under %s, want %q", c.name, stored, key, value)
		}
	}
}

// A store may answer an empty value as it answers an absent key. The empty
// record is refused, never taken as absent.
func TestGenerations_EmptyRecordIsNotAbsent(t *testing.T) {
	open := func(t *testing.T) (*GenerationRecords, *storeReads) {
		t.Helper()
		kv := &storeReads{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
		kv.get = func(ctx context.Context, key string) ([]byte, error) {
			value, err := kv.MemoryKVStore.Get(ctx, key)
			if len(value) == 0 {
				return nil, err
			}
			return value, err
		}
		return newGenerationRecords(t, dao.NewStoreFactory(kv)), kv
	}
	down := func(context.Context, string) (bool, error) { return false, errStoreDown }
	empty := func(t *testing.T, kv *storeReads) {
		t.Helper()
		if err := kv.Put(context.Background(), storedGenerationKey, []byte{}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("empty", func(t *testing.T) {
		r, kv := open(t)
		empty(t, kv)
		wantRefusedInPlace(t, r, kv.MemoryKVStore, nil, ErrGenerationStore)
	})
	t.Run("empty, and the store cannot confirm it", func(t *testing.T) {
		r, kv := open(t)
		empty(t, kv)
		kv.exists = down
		wantRefusedInPlace(t, r, kv.MemoryKVStore, nil, ErrGenerationStore, errStoreDown)
	})
	t.Run("absent", func(t *testing.T) {
		r, _ := open(t)
		wantGeneration(t, r, testVM(), 0)
		if err := r.Forget(context.Background(), testVM()); err != nil {
			t.Errorf("Forget: %v", err)
		}
		mustRecord(t, r, testVM(), 1)
		wantGeneration(t, r, testVM(), 1)
	})
	// A first record written between the read and its confirmation is read.
	t.Run("written before the confirmation", func(t *testing.T) {
		r, kv := open(t)
		kv.exists = func(ctx context.Context, key string) (bool, error) {
			if err := kv.Put(ctx, key, storedForm(t, 1, "7")); err != nil {
				t.Error(err)
			}
			return kv.MemoryKVStore.Exists(ctx, key)
		}
		wantGeneration(t, r, testVM(), 7)
	})
}

// A read that fails as the context ends reports the context's error, also
// when the store returns one of its own.
func TestGenerations_RecordReportsACancelledRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	value := storedForm(t, 1, "7")
	kv := &storeReads{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	if err := kv.Put(ctx, storedGenerationKey, value); err != nil {
		t.Fatal(err)
	}
	kv.get = func(context.Context, string) ([]byte, error) {
		cancel()
		return nil, errStoreDown
	}
	r := newGenerationRecords(t, dao.NewStoreFactory(kv))
	if err := r.Record(ctx, testVM(), 8); !errors.Is(err, ErrGenerationStore) || !errors.Is(err, context.Canceled) {
		t.Errorf("Record = %v, want %v with %v", err, ErrGenerationStore, context.Canceled)
	}
	if _, stored := storedGeneration(t, kv.MemoryKVStore); !bytes.Equal(stored, value) {
		t.Errorf("after Record the store holds %s, want %s", stored, value)
	}
}

// A record found where testVM's belongs but naming another VM is refused:
// the storage key is a hash, and only the natural key says whose it is.
func TestGenerations_RecordOfAnotherVMUnderTheKeyIsRefused(t *testing.T) {
	own, err := generationKey(testVM())
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*VMRef){
		"another tenant": func(vm *VMRef) { vm.Tenant = "globex" },
		"another VM":     func(vm *VMRef) { vm.VMID = "vm-2" },
	} {
		t.Run(name, func(t *testing.T) {
			other := testVM()
			change(&other)
			key, err := generationKey(other)
			if err != nil {
				t.Fatal(err)
			}
			plain := storedForm(t, 1, "7")
			value := bytes.Replace(plain, []byte(own), []byte(key), 1)
			if bytes.Equal(value, plain) {
				t.Fatalf("the stored form does not hold the key %q", own)
			}
			r, kv := openStored(t, value)
			wantRefusedInPlace(t, r, kv, value, ErrGenerationStore)
		})
	}
}

func TestAppraise_GenerationFromTheRecord(t *testing.T) {
	w := newWorld(t)
	r := newGenerationRecords(t, testutil.NewMemoryDAOFactory())
	w.app.Generations = r
	this := w.vmRef(testVMID, &w.hostEKKey.PublicKey)

	// Only another host's VM of the same ID is recorded.
	mustRecord(t, r, w.vmRef(testVMID, &newKey(t).PublicKey), 9)
	w.refused(ErrGenerationUnknown)

	for _, generation := range []uint64{5, 6} {
		mustRecord(t, r, this, generation)
		got, err := w.appraise()
		if err != nil {
			t.Fatalf("Appraise: %v", err)
		}
		if got.Generation != generation {
			t.Fatalf("vtpm.generation = %d, want the recorded %d", got.Generation, generation)
		}
	}

	r.records = &failing{GenericDAO: r.records, op: "read"}
	w.refused(ErrGenerationUnknown)
}
