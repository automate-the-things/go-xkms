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

package providers

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	txtZone = "example.com."
	txtName = "_acme-challenge.example.com."
)

// fakeRecordSets is one zone in memory. The before hooks run ahead of a write,
// where another writer or a failing service would act.
type fakeRecordSets struct {
	mu   sync.Mutex
	sets []RecordSet

	listErr       error
	beforeCreate  func(f *fakeRecordSets) error
	beforeReplace func(f *fakeRecordSets) error
	beforeDelete  func(f *fakeRecordSets) error
}

func (f *fakeRecordSets) index(name, recordType string) int {
	return slices.IndexFunc(f.sets, func(s RecordSet) bool { return s.Name == name && s.Type == recordType })
}

func (f *fakeRecordSets) ListRecordSets(_ context.Context, zone string) ([]RecordSet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	if zone != txtZone {
		return nil, ErrZoneNotFound
	}
	return slices.Clone(f.sets), nil
}

func (f *fakeRecordSets) CreateRecordSet(_ context.Context, _ string, set RecordSet) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beforeCreate != nil {
		if err := f.beforeCreate(f); err != nil {
			return err
		}
	}
	if f.index(set.Name, set.Type) >= 0 {
		return ErrRecordSetExists
	}
	f.sets = append(f.sets, set)
	return nil
}

func (f *fakeRecordSets) ReplaceRecordSet(_ context.Context, _ string, set RecordSet) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beforeReplace != nil {
		if err := f.beforeReplace(f); err != nil {
			return err
		}
	}
	at := f.index(set.Name, set.Type)
	if at < 0 {
		return ErrRecordNotFound
	}
	f.sets[at] = set
	return nil
}

func (f *fakeRecordSets) DeleteRecordSet(_ context.Context, _, name, recordType string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beforeDelete != nil {
		if err := f.beforeDelete(f); err != nil {
			return err
		}
	}
	if at := f.index(name, recordType); at >= 0 {
		f.sets = slices.Delete(f.sets, at, at+1)
	}
	return nil
}

func (f *fakeRecordSets) requireSets(t *testing.T, want ...RecordSet) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sets) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(f.sets, want) {
		t.Fatalf("zone holds %+v, want %+v", f.sets, want)
	}
}

func fixedZone(zone string) ZoneFinder {
	return func(context.Context, string, []string) (string, error) { return zone, nil }
}

func newTXT(f *fakeRecordSets) Provider {
	return NewTXTProvider(f, TXTConfig{Name: "fake", ZoneFinder: fixedZone(txtZone), TTL: 60})
}

func txtSet(ttl int, values ...string) RecordSet {
	return RecordSet{Name: txtName, Type: "TXT", TTL: ttl, Values: values}
}

func mustPresent(t *testing.T, p Provider, fqdn, value string) {
	t.Helper()
	if err := p.Present(context.Background(), "example.com", fqdn, value); err != nil {
		t.Fatalf("Present %s: %v", value, err)
	}
}

func mustCleanUp(t *testing.T, p Provider, fqdn, value string) {
	t.Helper()
	if err := p.CleanUp(context.Background(), "example.com", fqdn, value); err != nil {
		t.Fatalf("CleanUp %s: %v", value, err)
	}
}

func TestTXTProvider_PresentCreatesThenAddsValue(t *testing.T) {
	other := RecordSet{Name: txtName, Type: "TLSA", TTL: 5, Values: []string{"3 1 1 ab"}}
	f := &fakeRecordSets{sets: []RecordSet{other}}
	p := newTXT(f)

	mustPresent(t, p, txtName, "one")
	f.requireSets(t, other, txtSet(60, "one"))
	// The same name in another spelling is the same record set.
	mustPresent(t, p, "_ACME-challenge.example.com", "two")
	f.requireSets(t, other, txtSet(60, "one", "two"))
	mustPresent(t, p, txtName, "one")
	f.requireSets(t, other, txtSet(60, "one", "two"))
}

func TestTXTProvider_PresentKeepsTTLOfExistingSet(t *testing.T) {
	f := &fakeRecordSets{sets: []RecordSet{txtSet(900, "operator")}}
	mustPresent(t, newTXT(f), txtName, "one")
	f.requireSets(t, txtSet(900, "operator", "one"))
}

func TestTXTProvider_DefaultTTL(t *testing.T) {
	f := &fakeRecordSets{}
	mustPresent(t, NewTXTProvider(f, TXTConfig{ZoneFinder: fixedZone("Example.com")}), txtName, "one")
	f.requireSets(t, txtSet(DefaultTTL, "one"))
}

func TestTXTProvider_CleanUpRemovesValueThenSet(t *testing.T) {
	f := &fakeRecordSets{sets: []RecordSet{txtSet(60, "one", "two")}}
	p := newTXT(f)

	mustCleanUp(t, p, txtName, "one")
	f.requireSets(t, txtSet(60, "two"))
	mustCleanUp(t, p, txtName, "two")
	f.requireSets(t)
}

func TestTXTProvider_CleanUpMissingIsNoError(t *testing.T) {
	f := &fakeRecordSets{}
	mustCleanUp(t, newTXT(f), txtName, "one")
	f.requireSets(t)

	f = &fakeRecordSets{sets: []RecordSet{txtSet(60, "two")}}
	mustCleanUp(t, newTXT(f), txtName, "one")
	f.requireSets(t, txtSet(60, "two"))
}

// timedRecordSets is a RecordSetProvider with its own propagation settings.
type timedRecordSets struct{ *fakeRecordSets }

func (timedRecordSets) Timeout() (timeout, interval time.Duration) {
	return 7 * time.Minute, 11 * time.Second
}

func TestTXTProvider_ForwardsTimeout(t *testing.T) {
	cases := []struct {
		name              string
		records           RecordSetProvider
		timeout, interval time.Duration
	}{
		{"its own", timedRecordSets{&fakeRecordSets{}}, 7 * time.Minute, 11 * time.Second},
		{"none", &fakeRecordSets{}, PropagationTimeout, PropagationPoll},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := NewTXTProvider(tc.records, TXTConfig{}).(ProviderTimeout)
			if !ok {
				t.Fatal("the TXT provider does not implement ProviderTimeout")
			}
			if timeout, interval := p.Timeout(); timeout != tc.timeout || interval != tc.interval {
				t.Fatalf("Timeout() = %v, %v, want %v, %v", timeout, interval, tc.timeout, tc.interval)
			}
		})
	}
}

// TestTXTProvider_ConcurrentPresentKeepsEveryValue fails when two changes of
// one provider list the zone before either has written.
func TestTXTProvider_ConcurrentPresentKeepsEveryValue(t *testing.T) {
	f := &fakeRecordSets{}
	p := newTXT(f)
	values := strings.Split("abcdefghijklmnopqrstuvwxyz", "")
	errs := make(chan error, len(values))
	for _, v := range values {
		go func() { errs <- p.Present(context.Background(), "example.com", txtName, v) }()
	}
	for range values {
		if err := <-errs; err != nil {
			t.Errorf("Present: %v", err)
		}
	}
	if len(f.sets) != 1 {
		t.Fatalf("zone holds %+v, want one record set", f.sets)
	}
	got := slices.Sorted(slices.Values(f.sets[0].Values))
	if !slices.Equal(got, values) {
		t.Fatalf("values = %v, want %v", got, values)
	}
}

func TestTXTProvider_WaitForTurnEndsWithContext(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f := &fakeRecordSets{beforeCreate: func(*fakeRecordSets) error {
		once.Do(func() { close(entered) })
		<-release
		return nil
	}}
	p := newTXT(f)
	first := make(chan error, 1)
	go func() { first <- p.Present(context.Background(), "example.com", txtName, "one") }()
	<-entered

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	second := make(chan error, 1)
	go func() { second <- p.Present(ctx, "example.com", txtName, "two") }()
	select {
	case err := <-second:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Present while another change runs: %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("Present with a cancelled context still waits for the other change")
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first Present: %v", err)
	}
	f.requireSets(t, txtSet(60, "one"))
}

// TestTXTProvider_StartsOverAfterAnotherWriter covers a set that another
// process creates or deletes between the listing and the write.
func TestTXTProvider_StartsOverAfterAnotherWriter(t *testing.T) {
	t.Run("created", func(t *testing.T) {
		f := &fakeRecordSets{beforeCreate: func(f *fakeRecordSets) error {
			f.sets = []RecordSet{txtSet(30, "theirs")}
			return nil
		}}
		mustPresent(t, newTXT(f), txtName, "ours")
		f.requireSets(t, txtSet(30, "theirs", "ours"))
	})
	t.Run("deleted", func(t *testing.T) {
		f := &fakeRecordSets{sets: []RecordSet{txtSet(30, "theirs")}, beforeReplace: func(f *fakeRecordSets) error {
			f.sets = nil
			return nil
		}}
		mustPresent(t, newTXT(f), txtName, "ours")
		f.requireSets(t, txtSet(60, "ours"))
	})
	t.Run("never settles", func(t *testing.T) {
		attempts := 0
		f := &fakeRecordSets{beforeCreate: func(*fakeRecordSets) error {
			attempts++
			return ErrRecordSetExists
		}}
		err := newTXT(f).Present(context.Background(), "example.com", txtName, "ours")
		if !errors.Is(err, ErrRecordSetExists) || attempts != txtAttempts {
			t.Fatalf("Present = %v after %d attempts, want ErrRecordSetExists after %d", err, attempts, txtAttempts)
		}
	})
}

func TestTXTProvider_ErrorsNameOperation(t *testing.T) {
	broken := errors.New("service broke")
	fail := func(*fakeRecordSets) error { return broken }
	noZone := func(context.Context, string, []string) (string, error) { return "", broken }
	cases := []struct {
		operation string
		records   *fakeRecordSets
		finder    ZoneFinder
		cleanUp   bool
		want      error
	}{
		{"find zone", &fakeRecordSets{}, noZone, false, broken},
		{"find zone", &fakeRecordSets{}, fixedZone(""), false, ErrZoneNotFound},
		{"list record sets", &fakeRecordSets{listErr: broken}, fixedZone(txtZone), false, broken},
		{"list record sets", &fakeRecordSets{}, fixedZone("example.org."), true, ErrZoneNotFound},
		{"create record set", &fakeRecordSets{beforeCreate: fail}, fixedZone(txtZone), false, broken},
		{"replace record set", &fakeRecordSets{sets: []RecordSet{txtSet(60, "two")}, beforeReplace: fail}, fixedZone(txtZone), false, broken},
		{"delete record set", &fakeRecordSets{sets: []RecordSet{txtSet(60, "one")}, beforeDelete: fail}, fixedZone(txtZone), true, broken},
	}
	for _, tc := range cases {
		t.Run(tc.operation+" "+tc.want.Error(), func(t *testing.T) {
			p := NewTXTProvider(tc.records, TXTConfig{Name: "fake", ZoneFinder: tc.finder})
			act := p.Present
			if tc.cleanUp {
				act = p.CleanUp
			}
			err := act(context.Background(), "example.com", txtName, "one")
			var provErr *ProviderError
			if !errors.As(err, &provErr) || !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want a ProviderError that wraps %v", err, tc.want)
			}
			if provErr.Provider != "fake" || provErr.Operation != tc.operation || provErr.Domain != txtName {
				t.Fatalf("error names %q %q %q, want fake, %q, %q", provErr.Provider, provErr.Operation, provErr.Domain, tc.operation, txtName)
			}
		})
	}
}
