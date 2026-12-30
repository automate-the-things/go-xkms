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

package devicereg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// subjects returns the subjects of shares, in order.
func subjects(shares []Share) []string {
	out := make([]string, 0, len(shares))
	for _, s := range shares {
		out = append(out, s.Subject)
	}
	return out
}

// pairShared pairs tenant's device id on r and fails the test on an error.
func pairShared(t *testing.T, r *Registry, tenant, id string) {
	t.Helper()
	if err := r.Pair(context.Background(), tenant, testDevice(id)); err != nil {
		t.Fatalf("Pair %s/%s: %v", tenant, id, err)
	}
}

// TestShareAndUnshare holds that Share records one share per subject,
// ordered by subject, keeps the first share of a subject shared twice, and
// that Unshare removes exactly the subject's share, also from a revoked
// device, and succeeds when the subject holds none.
func TestShareAndUnshare(t *testing.T) {
	ctx := context.Background()
	r := newTestRegistry(t)
	pairShared(t, r, "acme", "d1")
	at := pairedAt.Add(time.Hour)
	if err := r.Share(ctx, "acme", "d1", Share{Subject: "bob", SharedAt: at, SharedBy: "alice"}); err != nil {
		t.Fatalf("Share bob: %v", err)
	}
	if err := r.Share(ctx, "acme", "d1", Share{Subject: "carol", SharedAt: at, SharedBy: "alice"}); err != nil {
		t.Fatalf("Share carol: %v", err)
	}
	if err := r.Share(ctx, "acme", "d1", Share{Subject: "ann", SharedAt: at, SharedBy: "alice"}); err != nil {
		t.Fatalf("Share ann: %v", err)
	}
	// A second share of bob succeeds and keeps the first.
	if err := r.Share(ctx, "acme", "d1", Share{Subject: "bob", SharedAt: at.Add(time.Hour), SharedBy: "mallory"}); err != nil {
		t.Fatalf("second Share bob: %v", err)
	}
	got, err := r.Get(ctx, "acme", "d1")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ann", "bob", "carol"}; fmt.Sprint(subjects(got.Shares)) != fmt.Sprint(want) {
		t.Fatalf("shares = %v; want %v", subjects(got.Shares), want)
	}
	if bob := got.Shares[1]; !bob.SharedAt.Equal(at) || bob.SharedBy != "alice" {
		t.Fatalf("bob's share = %+v; want the first share, at %v by alice", bob, at)
	}

	if err := r.Unshare(ctx, "acme", "d1", "bob"); err != nil {
		t.Fatalf("Unshare bob: %v", err)
	}
	if err := r.Unshare(ctx, "acme", "d1", "bob"); err != nil {
		t.Fatalf("Unshare bob twice: %v", err)
	}
	if err := r.Revoke(ctx, "acme", "d1", at); err != nil {
		t.Fatal(err)
	}
	if err := r.Unshare(ctx, "acme", "d1", "ann"); err != nil {
		t.Fatalf("Unshare ann from a revoked device: %v", err)
	}
	got, err = r.Get(ctx, "acme", "d1")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"carol"}; fmt.Sprint(subjects(got.Shares)) != fmt.Sprint(want) {
		t.Fatalf("shares after unshare = %v; want %v", subjects(got.Shares), want)
	}
}

// TestShareRefusesInvalidInput holds that Share and Unshare refuse an
// invalid subject, a share with no time, a revoked device, an ID the tenant
// does not hold, a bad ID and an empty tenant, and record nothing.
func TestShareRefusesInvalidInput(t *testing.T) {
	ctx := context.Background()
	r := newTestRegistry(t)
	pairShared(t, r, "acme", "d1")
	pairShared(t, r, "acme", "gone")
	if err := r.Revoke(ctx, "acme", "gone", pairedAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	ok := Share{Subject: "bob", SharedAt: pairedAt}
	cases := []struct {
		name   string
		tenant string
		id     string
		share  Share
		want   error
	}{
		{"empty subject", "acme", "d1", Share{SharedAt: pairedAt}, ErrInvalidShare},
		{"control character", "acme", "d1", Share{Subject: "bob\n", SharedAt: pairedAt}, ErrInvalidShare},
		{"invalid UTF-8", "acme", "d1", Share{Subject: "bob\xff", SharedAt: pairedAt}, ErrInvalidShare},
		{"too long", "acme", "d1", Share{Subject: strings.Repeat("b", maxSubjectLen+1), SharedAt: pairedAt}, ErrInvalidShare},
		{"no time", "acme", "d1", Share{Subject: "bob"}, ErrInvalidShare},
		{"revoked device", "acme", "gone", ok, ErrDeviceRevoked},
		{"missing device", "acme", "missing", ok, ErrDeviceNotFound},
		{"bad ID", "acme", "bad/id", ok, ErrInvalidID},
		{"empty tenant", "", "d1", ok, ErrInvalidTenant},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := r.Share(ctx, tc.tenant, tc.id, tc.share); !errors.Is(err, tc.want) {
				t.Fatalf("Share = %v; want %v", err, tc.want)
			}
		})
	}
	for _, id := range []string{"d1", "gone"} {
		got, err := r.Get(ctx, "acme", id)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Shares) != 0 {
			t.Fatalf("%s shares after refused shares = %v; want none", id, subjects(got.Shares))
		}
	}
	if err := r.Unshare(ctx, "acme", "d1", ""); !errors.Is(err, ErrInvalidShare) {
		t.Fatalf("Unshare empty subject = %v; want ErrInvalidShare", err)
	}
	if err := r.Unshare(ctx, "acme", "missing", "bob"); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("Unshare missing device = %v; want ErrDeviceNotFound", err)
	}
	if err := r.Unshare(ctx, "", "d1", "bob"); !errors.Is(err, ErrInvalidTenant) {
		t.Fatalf("Unshare empty tenant = %v; want ErrInvalidTenant", err)
	}
}

// TestShareTenantIsolation holds that a share writes only the named
// tenant's record: another tenant's device of the same ID keeps no share,
// and a tenant cannot share or unshare an ID only another tenant holds.
func TestShareTenantIsolation(t *testing.T) {
	ctx := context.Background()
	r := newTestRegistry(t)
	pairShared(t, r, "acme", "d1")
	pairShared(t, r, "initech", "d1")
	pairShared(t, r, "initech", "only-initech")
	share := Share{Subject: "bob", SharedAt: pairedAt}
	if err := r.Share(ctx, "acme", "d1", share); err != nil {
		t.Fatal(err)
	}
	other, err := r.Get(ctx, "initech", "d1")
	if err != nil {
		t.Fatal(err)
	}
	if len(other.Shares) != 0 {
		t.Fatalf("initech d1 shares = %v; want none", subjects(other.Shares))
	}
	if err := r.Share(ctx, "acme", "only-initech", share); !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("Share of another tenant's device = %v; want ErrDeviceNotFound", err)
	}
	if err := r.Share(ctx, "initech", "d1", share); err != nil {
		t.Fatal(err)
	}
	if err := r.Unshare(ctx, "initech", "d1", "bob"); err != nil {
		t.Fatal(err)
	}
	mine, err := r.Get(ctx, "acme", "d1")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(subjects(mine.Shares)) != "[bob]" {
		t.Fatal("initech's unshare removed acme's share")
	}
}

// TestShareConcurrentAcrossRegistries holds that concurrent shares of one
// device from two registries on one store all land: no share is lost to a
// concurrent write.
func TestShareConcurrentAcrossRegistries(t *testing.T) {
	ctx := context.Background()
	mem := qrdbsdk.NewMemoryKVStore()
	var regs [2]*Registry
	for i := range regs {
		r, err := NewRegistry(dao.NewStoreFactory(mem))
		if err != nil {
			t.Fatal(err)
		}
		regs[i] = r
	}
	pairShared(t, regs[0], "acme", "d1")
	const n = maxRevokeAttempts
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- regs[i%2].Share(ctx, "acme", "d1", Share{Subject: fmt.Sprintf("user-%d", i), SharedAt: pairedAt})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Share: %v", err)
		}
	}
	got, err := regs[1].Get(ctx, "acme", "d1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Shares) != n {
		t.Fatalf("shares = %v; want %d", subjects(got.Shares), n)
	}
}

// pauseKV is a memory store whose first compare-and-swap signals arrived
// and waits on release before it runs.
type pauseKV struct {
	*qrdbsdk.MemoryKVStore
	once    sync.Once
	arrived chan struct{}
	release chan struct{}
}

func (kv *pauseKV) CompareAndSwap(ctx context.Context, key string, old, next []byte) (bool, error) {
	kv.once.Do(func() {
		close(kv.arrived)
		<-kv.release
	})
	return kv.MemoryKVStore.CompareAndSwap(ctx, key, old, next)
}

// TestShareRechecksRevocationAfterLostSwap holds that a Share paused before
// its first swap, while a second registry revokes the device, loses that
// swap, rereads the revoked record and refuses with ErrDeviceRevoked,
// leaving the share list unchanged.
func TestShareRechecksRevocationAfterLostSwap(t *testing.T) {
	ctx := context.Background()
	mem := qrdbsdk.NewMemoryKVStore()
	other, err := NewRegistry(dao.NewStoreFactory(mem))
	if err != nil {
		t.Fatal(err)
	}
	pairShared(t, other, "acme", "d1")
	if err := other.Share(ctx, "acme", "d1", Share{Subject: "bob", SharedAt: pairedAt}); err != nil {
		t.Fatal(err)
	}
	kv := &pauseKV{MemoryKVStore: mem, arrived: make(chan struct{}), release: make(chan struct{})}
	paused, err := NewRegistry(dao.NewStoreFactory(kv))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- paused.Share(ctx, "acme", "d1", Share{Subject: "carol", SharedAt: pairedAt})
	}()
	select {
	case <-kv.arrived:
	case err := <-done:
		t.Fatalf("Share returned %v before its first swap", err)
	case <-time.After(10 * time.Second):
		t.Fatal("Share never reached its first swap")
	}
	if err := other.Revoke(ctx, "acme", "d1", pairedAt.Add(time.Hour)); err != nil {
		t.Fatalf("Revoke while Share is paused: %v", err)
	}
	close(kv.release)
	if err := <-done; !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("Share after a concurrent revoke = %v; want ErrDeviceRevoked", err)
	}
	got, err := other.Get(ctx, "acme", "d1")
	if err != nil {
		t.Fatal(err)
	}
	if got.RevokedAt == nil {
		t.Fatal("device not revoked")
	}
	if want := []string{"bob"}; fmt.Sprint(subjects(got.Shares)) != fmt.Sprint(want) {
		t.Fatalf("shares after the refused share = %v; want %v", subjects(got.Shares), want)
	}
}

// TestShareRefusesNonAtomicStore holds that Share and Unshare on a store
// without compare-and-swap are refused and write nothing.
func TestShareRefusesNonAtomicStore(t *testing.T) {
	ctx := context.Background()
	mem := qrdbsdk.NewMemoryKVStore()
	seed, err := NewRegistry(dao.NewStoreFactory(mem))
	if err != nil {
		t.Fatal(err)
	}
	pairShared(t, seed, "acme", "d1")
	if err := seed.Share(ctx, "acme", "d1", Share{Subject: "bob", SharedAt: pairedAt}); err != nil {
		t.Fatal(err)
	}
	r, err := NewRegistry(dao.NewStoreFactory(nonAtomicKV{mem}))
	if err != nil {
		t.Fatal(err)
	}
	var storeErr *StoreError
	err = r.Share(ctx, "acme", "d1", Share{Subject: "carol", SharedAt: pairedAt})
	if !errors.As(err, &storeErr) || storeErr.Op != "share" || !errors.Is(err, qrdbsdk.ErrKVAtomicWriteUnsupported) {
		t.Fatalf("Share on a non-atomic store = %v; want a share StoreError matching ErrKVAtomicWriteUnsupported", err)
	}
	err = r.Unshare(ctx, "acme", "d1", "bob")
	if !errors.As(err, &storeErr) || storeErr.Op != "unshare" || !errors.Is(err, qrdbsdk.ErrKVAtomicWriteUnsupported) {
		t.Fatalf("Unshare on a non-atomic store = %v; want an unshare StoreError matching ErrKVAtomicWriteUnsupported", err)
	}
	got, err := seed.Get(ctx, "acme", "d1")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"bob"}; fmt.Sprint(subjects(got.Shares)) != fmt.Sprint(want) {
		t.Fatalf("shares after refused writes = %v; want %v", subjects(got.Shares), want)
	}
}

// TestShareGivesUpOnConflict holds that a share and an unshare whose every
// compare-and-swap loses end in a StoreError matching ErrShareConflict.
func TestShareGivesUpOnConflict(t *testing.T) {
	ctx := context.Background()
	mem := qrdbsdk.NewMemoryKVStore()
	seed, err := NewRegistry(dao.NewStoreFactory(mem))
	if err != nil {
		t.Fatal(err)
	}
	pairShared(t, seed, "acme", "d1")
	if err := seed.Share(ctx, "acme", "d1", Share{Subject: "bob", SharedAt: pairedAt}); err != nil {
		t.Fatal(err)
	}
	r, err := NewRegistry(dao.NewStoreFactory(missKV{mem}))
	if err != nil {
		t.Fatal(err)
	}
	var storeErr *StoreError
	err = r.Share(ctx, "acme", "d1", Share{Subject: "carol", SharedAt: pairedAt})
	if !errors.As(err, &storeErr) || storeErr.Op != "share" || !errors.Is(err, ErrShareConflict) {
		t.Fatalf("Share on a store that never swaps = %v; want a share StoreError matching ErrShareConflict", err)
	}
	err = r.Unshare(ctx, "acme", "d1", "bob")
	if !errors.As(err, &storeErr) || storeErr.Op != "unshare" || !errors.Is(err, ErrShareConflict) {
		t.Fatalf("Unshare on a store that never swaps = %v; want an unshare StoreError matching ErrShareConflict", err)
	}
}

// TestSubjectRule holds the subject rule: 1 to 256 bytes of valid UTF-8
// with no control character.
func TestSubjectRule(t *testing.T) {
	for _, ok := range []string{"bob", "CN=bob,O=acme", "bob@acme.example", "Zoë", strings.Repeat("b", maxSubjectLen)} {
		if err := validateSubject(ok); err != nil {
			t.Errorf("validateSubject(%q) = %v; want nil", ok, err)
		}
	}
	for _, bad := range []string{"", "bob\x00", "bob\t", "\x7f", "bob\xff", strings.Repeat("b", maxSubjectLen+1)} {
		if err := validateSubject(bad); !errors.Is(err, ErrInvalidShare) {
			t.Errorf("validateSubject(%q) = %v; want ErrInvalidShare", bad, err)
		}
	}
}
