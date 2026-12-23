// Copyright (c) 2025-2026 Jeremy Hahn
// Copyright (c) 2025-2026 Automate The Things, LLC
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

package dnssec

import (
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The order of names is that of RFC 4034, section 6.1, its own example.
func TestCompareNames(t *testing.T) {
	names := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.",
		"z.example.", "\\001.z.example.", "*.z.example.", "\\200.z.example."}
	for i, a := range names {
		for j, b := range names {
			if got := compareNames(a, b); (got < 0) != (i < j) || (got == 0) != (i == j) {
				t.Errorf("compareNames(%q, %q) = %d", a, b, got)
			}
		}
	}
}

// NSEC records that do not speak for the name, or the type, prove nothing.
func TestNSECProofs(t *testing.T) {
	d := &denial{zone: "example."}
	for _, rr := range testRRs(t,
		"example. 300 IN NSEC a.example. NS SOA RRSIG NSEC DNSKEY",
		"a.example. 300 IN NSEC x.ent.example. A RRSIG NSEC",
		"x.ent.example. 300 IN NSEC moved.example. A RRSIG NSEC",
		"moved.example. 300 IN NSEC sub.example. DNAME RRSIG NSEC",
		"sub.example. 300 IN NSEC www.example. NS RRSIG NSEC",
		"www.example. 300 IN NSEC example. CNAME RRSIG NSEC",
	) {
		d.nsec = append(d.nsec, rr.(*dns.NSEC))
	}
	noData := func(name string, qtype uint16) error { _, err := d.noData(name, qtype); return err }
	nameError := func(name string) error { _, err := d.nameError(name); return err }
	for _, tc := range []struct {
		what   string
		err    error
		proven bool
	}{
		{"a name between two", nameError("b.example."), true},
		{"a name after the last", nameError("zz.example."), true},
		{"a name under one that exists", nameError("b.a.example."), true},
		{"a name that exists", nameError("a.example."), false},
		{"an empty non-terminal", nameError("ent.example."), false},
		{"a name under a delegation", nameError("x.sub.example."), false},
		{"a name under a DNAME", nameError("x.moved.example."), false},
		{"a name outside the zone", nameError("example2."), false},
		{"no data at a name", noData("a.example.", dns.TypeTXT), true},
		{"no data at an empty non-terminal", noData("ent.example.", dns.TypeA), true},
		{"a type that exists", noData("a.example.", dns.TypeA), false},
		{"a name with a CNAME", noData("www.example.", dns.TypeA), false},
		{"no DS at a delegation", noData("sub.example.", dns.TypeDS), true},
		{"another type at a delegation", noData("sub.example.", dns.TypeA), false},
		{"DS from the child's side", noData("example.", dns.TypeDS), false},
		{"no data at a missing name", noData("b.example.", dns.TypeA), false},
		{"an unsigned delegation", d.unsignedDelegation("sub.example."), true},
		{"a delegation at the apex", d.unsignedDelegation("example."), false},
		{"a delegation at a plain name", d.unsignedDelegation("a.example."), false},
		{"a delegation at a missing name", d.unsignedDelegation("b.example."), false},
	} {
		if (tc.err == nil) != tc.proven {
			t.Errorf("%s: %v, want proven %t", tc.what, tc.err, tc.proven)
		}
		if tc.err != nil && !errors.Is(tc.err, errBogus) {
			t.Errorf("%s: %v is not bogus", tc.what, tc.err)
		}
	}
	if _, err := d.noCloser("b.example.", "example."); err != nil {
		t.Errorf("the wildcard of the apex answers b.example.: %v", err)
	}
	if _, err := d.noCloser("b.a.example.", "example."); err == nil {
		t.Error("the wildcard of the apex answered under a.example., which exists")
	}
}

// NSEC3 records with parameters the resolver does not read, and records
// expanded from a wildcard, are not taken.
func TestNewDenialSkips(t *testing.T) {
	now := time.Now()
	k := newTestKey(t, "example.", algByName(t, "Ed25519"))
	z := newSignedZone(t, "example.", []*testKey{k}, "www.example. 3600 IN A 192.0.2.1")
	z.hashed = true
	take := func(change func(*dns.NSEC3)) int {
		rr := z.denialAt("example.")[0].(*dns.NSEC3)
		change(rr)
		msg := &dns.Msg{Ns: z.signed([]dns.RR{rr}, rr.Hdr.Name)}
		return len(newDenial(msg, "example.", []*dns.DNSKEY{k.dnskey}, now).nsec3)
	}
	if take(func(*dns.NSEC3) {}) != 1 {
		t.Fatal("a good record was not taken")
	}
	for what, change := range map[string]func(*dns.NSEC3){
		"hash algorithm": func(n *dns.NSEC3) { n.Hash = 2 },
		"flags":          func(n *dns.NSEC3) { n.Flags = 2 },
		"depth":          func(n *dns.NSEC3) { n.Hdr.Name = "x." + n.Hdr.Name },
	} {
		if take(change) != 0 {
			t.Errorf("%s: the record was taken", what)
		}
	}
	msg := &dns.Msg{Ns: z.signed(testRRs(t, "*.example. 300 IN NSEC example. A"), "x.example.")}
	if d := newDenial(msg, "example.", []*dns.DNSKEY{k.dnskey}, now); len(d.nsec) != 0 || d.skipped == nil {
		t.Error("a record expanded from a wildcard was taken")
	}
}
