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

// Package conformance runs a DNS provider through the
// providers.RecordSetProvider contract (SPEC row dns01-provider-tags): list,
// create, replace and delete, for record sets of type TXT and TLSA and of any
// type the target adds.
//
// The package is exported so a provider of another module runs the same suite
// unchanged:
//
//	func TestConformance(t *testing.T) {
//		conformance.Run(t, conformance.Target{
//			New:  func(t *testing.T) providers.RecordSetProvider { return newMyProvider(t) },
//			Zone: "example.com.",
//		})
//	}
//
// The suite writes only under names of its own in the target's zone, which
// start with "xkms-conformance-" and a random part (below "_443._tcp." for
// TLSA), and deletes every record set it created, so it can run against a live
// service.
package conformance

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers"
)

// DefaultTimeout bounds each provider call when Target.Timeout is zero.
const DefaultTimeout = 2 * time.Minute

// The TTLs the suite writes, in seconds. Every service accepts both.
const (
	createTTL  = 300
	replaceTTL = 600
)

const (
	typeTXT  = "TXT"
	typeTLSA = "TLSA"
)

// Target describes the provider under test.
type Target struct {
	// New returns the provider under test. It is called once per Run.
	// Required.
	New func(t *testing.T) providers.RecordSetProvider

	// Zone is the fully qualified name of a zone the provider can write, with
	// its trailing dot. Required.
	Zone string

	// Types adds record types to TXT and TLSA. Each maps to two or more
	// different values, in the form RecordSet.Values gives them, that one
	// record set of the type can hold together.
	Types map[string][]string

	// Timeout bounds each provider call. Zero selects DefaultTimeout.
	Timeout time.Duration
}

// suite carries the provider under test through the sections of one Run.
type suite struct {
	provider providers.RecordSetProvider
	zone     string
	timeout  time.Duration
	// id keeps the names of one Run apart from those of any other.
	id string
}

// Run runs every section of the suite against target as subtests of t.
func Run(t *testing.T, target Target) {
	t.Helper()
	if target.New == nil {
		t.Fatal("conformance: Target.New is required")
	}
	if len(target.Zone) < 2 || !strings.HasSuffix(target.Zone, ".") {
		t.Fatalf("conformance: Target.Zone %q is not a fully qualified zone name", target.Zone)
	}
	types := map[string][]string{
		typeTXT: {
			"LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0",
			`spaces, "quotes" and a \ backslash`,
			strings.Repeat("0123456789", 30),
		},
		typeTLSA: {
			"3 1 1 " + strings.Repeat("0a", 32),
			"2 0 1 " + strings.Repeat("b1", 32),
		},
	}
	for name, values := range target.Types {
		if len(values) < 2 || values[0] == values[1] {
			t.Fatalf("conformance: Target.Types[%q] needs two different values", name)
		}
		types[name] = values
	}
	provider := target.New(t)
	if provider == nil {
		t.Fatal("conformance: Target.New returned a nil provider")
	}

	s := &suite{
		provider: provider,
		zone:     target.Zone,
		timeout:  target.Timeout,
		id:       strings.ToLower(rand.Text()[:10]),
	}
	if s.timeout <= 0 {
		s.timeout = DefaultTimeout
	}

	names := make([]string, 0, len(types))
	for name := range types {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		values := types[name]
		t.Run(name, func(t *testing.T) {
			t.Run("Create", func(t *testing.T) { s.create(t, name, values) })
			t.Run("CreateExisting", func(t *testing.T) { s.createExisting(t, name, values) })
			t.Run("Replace", func(t *testing.T) { s.replace(t, name, values) })
			t.Run("ReplaceMissing", func(t *testing.T) { s.replaceMissing(t, name, values) })
			t.Run("Delete", func(t *testing.T) { s.delete(t, name, values) })
			t.Run("DeleteMissing", func(t *testing.T) { s.deleteMissing(t, name) })
			t.Run("SeveralValues", func(t *testing.T) { s.severalValues(t, name, values) })
		})
	}
	t.Run("TypesAtOneName", func(t *testing.T) { s.typesAtOneName(t, types) })
	t.Run("UnknownZone", func(t *testing.T) { s.unknownZone(t, types[typeTXT]) })
}

// ctx returns a context bounded by the suite's per-call timeout.
func (s *suite) ctx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	t.Cleanup(cancel)
	return ctx
}

// name is the fully qualified name a section writes for a record type.
func (s *suite) name(section, recordType string) string {
	name := "xkms-conformance-" + s.id + "-" + section + "." + s.zone
	if recordType == typeTLSA {
		return "_443._tcp." + name
	}
	return name
}

// mustCreate creates a record set and deletes it when t ends. The deletion is
// registered first, so a set that a failing call stored is deleted too.
func (s *suite) mustCreate(t *testing.T, set providers.RecordSet) {
	t.Helper()
	s.deleteAtEnd(t, set.Name, set.Type)
	if err := s.provider.CreateRecordSet(s.ctx(t), s.zone, copyOf(set)); err != nil {
		t.Fatalf("CreateRecordSet %s %s: %v", set.Name, set.Type, err)
	}
}

func (s *suite) deleteAtEnd(t *testing.T, name, recordType string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
		defer cancel()
		if err := s.provider.DeleteRecordSet(ctx, s.zone, name, recordType); err != nil {
			t.Errorf("conformance: record set %s %s may be left in the zone: %v", name, recordType, err)
		}
	})
}

// find lists the zone and returns its sets of one name and type.
func (s *suite) find(t *testing.T, name, recordType string) []providers.RecordSet {
	t.Helper()
	sets, err := s.provider.ListRecordSets(s.ctx(t), s.zone)
	if err != nil {
		t.Fatalf("ListRecordSets %s: %v", s.zone, err)
	}
	return slices.DeleteFunc(slices.Clone(sets), func(set providers.RecordSet) bool {
		return !strings.EqualFold(providers.ToFQDN(set.Name), name) || !strings.EqualFold(set.Type, recordType)
	})
}

// requireSet requires that the zone lists want, once and exactly.
func (s *suite) requireSet(t *testing.T, want providers.RecordSet) {
	t.Helper()
	found := s.find(t, want.Name, want.Type)
	if len(found) != 1 {
		t.Fatalf("the zone lists %d record sets %s %s, want 1", len(found), want.Name, want.Type)
	}
	got := found[0]
	if got.Name != want.Name || got.Type != want.Type {
		t.Errorf("the zone lists the set as %q %q, want %q %q", got.Name, got.Type, want.Name, want.Type)
	}
	if got.TTL != want.TTL {
		t.Errorf("%s %s has TTL %d, want %d", want.Name, want.Type, got.TTL, want.TTL)
	}
	gotValues, wantValues := slices.Clone(got.Values), slices.Clone(want.Values)
	slices.Sort(gotValues)
	slices.Sort(wantValues)
	if !slices.Equal(gotValues, wantValues) {
		t.Errorf("%s %s has values %q, want %q", want.Name, want.Type, gotValues, wantValues)
	}
}

// requireNone requires that the zone lists no set of the name and type.
func (s *suite) requireNone(t *testing.T, name, recordType, after string) {
	t.Helper()
	if found := s.find(t, name, recordType); len(found) != 0 {
		t.Errorf("the zone lists %s %s after %s", name, recordType, after)
	}
}

func (s *suite) create(t *testing.T, recordType string, values []string) {
	set := providers.RecordSet{Name: s.name("create", recordType), Type: recordType, TTL: createTTL, Values: values[:1]}
	s.mustCreate(t, set)
	s.requireSet(t, set)
}

func (s *suite) createExisting(t *testing.T, recordType string, values []string) {
	set := providers.RecordSet{Name: s.name("existing", recordType), Type: recordType, TTL: createTTL, Values: values[:1]}
	s.mustCreate(t, set)
	second := providers.RecordSet{Name: set.Name, Type: recordType, TTL: replaceTTL, Values: values[1:2]}
	if err := s.provider.CreateRecordSet(s.ctx(t), s.zone, copyOf(second)); !errors.Is(err, providers.ErrRecordSetExists) {
		t.Errorf("CreateRecordSet on an existing set: got %v, want providers.ErrRecordSetExists", err)
	}
	s.requireSet(t, set)
}

func (s *suite) replace(t *testing.T, recordType string, values []string) {
	set := providers.RecordSet{Name: s.name("replace", recordType), Type: recordType, TTL: createTTL, Values: values[:1]}
	s.mustCreate(t, set)
	set.TTL, set.Values = replaceTTL, values[1:2]
	if err := s.provider.ReplaceRecordSet(s.ctx(t), s.zone, copyOf(set)); err != nil {
		t.Fatalf("ReplaceRecordSet %s %s: %v", set.Name, set.Type, err)
	}
	s.requireSet(t, set)
}

func (s *suite) replaceMissing(t *testing.T, recordType string, values []string) {
	set := providers.RecordSet{Name: s.name("replace-missing", recordType), Type: recordType, TTL: createTTL, Values: values[:1]}
	s.deleteAtEnd(t, set.Name, set.Type)
	if err := s.provider.ReplaceRecordSet(s.ctx(t), s.zone, copyOf(set)); !errors.Is(err, providers.ErrRecordNotFound) {
		t.Errorf("ReplaceRecordSet of a missing set: got %v, want providers.ErrRecordNotFound", err)
	}
	s.requireNone(t, set.Name, set.Type, "a replace of a missing set")
}

func (s *suite) delete(t *testing.T, recordType string, values []string) {
	set := providers.RecordSet{Name: s.name("delete", recordType), Type: recordType, TTL: createTTL, Values: values[:2]}
	s.mustCreate(t, set)
	if err := s.provider.DeleteRecordSet(s.ctx(t), s.zone, set.Name, set.Type); err != nil {
		t.Fatalf("DeleteRecordSet %s %s: %v", set.Name, set.Type, err)
	}
	s.requireNone(t, set.Name, set.Type, "its deletion")
}

func (s *suite) deleteMissing(t *testing.T, recordType string) {
	if err := s.provider.DeleteRecordSet(s.ctx(t), s.zone, s.name("delete-missing", recordType), recordType); err != nil {
		t.Errorf("DeleteRecordSet of a missing set: got %v, want no error", err)
	}
}

// severalValues creates a set with every value, drops one and adds it again.
func (s *suite) severalValues(t *testing.T, recordType string, values []string) {
	set := providers.RecordSet{Name: s.name("several", recordType), Type: recordType, TTL: createTTL, Values: values}
	s.mustCreate(t, set)
	s.requireSet(t, set)
	for _, next := range [][]string{values[1:], values} {
		set.Values = next
		if err := s.provider.ReplaceRecordSet(s.ctx(t), s.zone, copyOf(set)); err != nil {
			t.Fatalf("ReplaceRecordSet %s %s with %d values: %v", set.Name, set.Type, len(next), err)
		}
		s.requireSet(t, set)
	}
}

// typesAtOneName holds a TXT and a TLSA set at one name and deletes one.
func (s *suite) typesAtOneName(t *testing.T, types map[string][]string) {
	name := s.name("types", typeTLSA)
	txt := providers.RecordSet{Name: name, Type: typeTXT, TTL: createTTL, Values: types[typeTXT][:1]}
	tlsa := providers.RecordSet{Name: name, Type: typeTLSA, TTL: replaceTTL, Values: types[typeTLSA][:1]}
	s.mustCreate(t, txt)
	s.mustCreate(t, tlsa)
	s.requireSet(t, txt)
	s.requireSet(t, tlsa)
	if err := s.provider.DeleteRecordSet(s.ctx(t), s.zone, name, typeTXT); err != nil {
		t.Fatalf("DeleteRecordSet %s %s: %v", name, typeTXT, err)
	}
	s.requireNone(t, name, typeTXT, "its deletion")
	s.requireSet(t, tlsa)
}

// unknownZone calls every method with a zone no service holds.
func (s *suite) unknownZone(t *testing.T, values []string) {
	zone := "xkms-conformance-" + s.id + ".invalid."
	set := providers.RecordSet{Name: "record." + zone, Type: typeTXT, TTL: createTTL, Values: values[:1]}
	_, listErr := s.provider.ListRecordSets(s.ctx(t), zone)
	for _, call := range []struct {
		method string
		err    error
	}{
		{"ListRecordSets", listErr},
		{"CreateRecordSet", s.provider.CreateRecordSet(s.ctx(t), zone, copyOf(set))},
		{"ReplaceRecordSet", s.provider.ReplaceRecordSet(s.ctx(t), zone, copyOf(set))},
		{"DeleteRecordSet", s.provider.DeleteRecordSet(s.ctx(t), zone, set.Name, set.Type)},
	} {
		if !errors.Is(call.err, providers.ErrZoneNotFound) {
			t.Errorf("%s in an unknown zone: got %v, want providers.ErrZoneNotFound", call.method, call.err)
		}
	}
}

// copyOf gives the provider values of its own, so that one that changes or
// keeps them does not change what the suite compares with.
func copyOf(set providers.RecordSet) providers.RecordSet {
	set.Values = slices.Clone(set.Values)
	return set
}
