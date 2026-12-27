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

package netguard

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// mustRanges parses ranges an operator may list.
func mustRanges(t *testing.T, ranges ...string) []netip.Prefix {
	t.Helper()
	parsed, err := ParseRanges(ranges)
	if err != nil {
		t.Fatalf("ParseRanges(%v): %v", ranges, err)
	}
	return parsed
}

// everyAddress lists all of both address families. ParseRanges refuses it;
// it shows that a refusal does not rest on what is listed.
func everyAddress() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
}

func TestAllowRanges_PublicAddressAllowed(t *testing.T) {
	t.Parallel()
	for name, ranges := range map[string][]netip.Prefix{
		"no range":  nil,
		"one range": mustRanges(t, "10.0.0.0/8"),
	} {
		allow := AllowRanges(ranges, nil)
		for _, addr := range []string{"8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
			if !allow(netip.MustParseAddr(addr)) {
				t.Errorf("%s: %s refused, want allowed", name, addr)
			}
		}
	}
}

func TestAllowRanges_ReservedOnlyInsideARange(t *testing.T) {
	t.Parallel()
	listed := AllowRanges(mustRanges(t, "10.1.0.0/16", "fd12:3456::/32", "64:ff9b::a01:0/112"), nil)
	none := AllowRanges(nil, nil)
	for _, tt := range []struct {
		addr string
		want bool
	}{
		{"10.1.2.3", true},
		{"::ffff:10.1.2.3", true},
		{"fd12:3456::1", true},
		{"fd12:3456::1%eth0", true},
		{"64:ff9b::a01:203", true}, // NAT64 of 10.1.2.3
		{"10.2.0.1", false},
		{"::ffff:10.2.0.1", false},
		{"192.168.0.1", false},
		{"100.64.0.1", false},
		{"fd12:3457::1", false},
		{"fec0::1%eth0", false},
		{"64:ff9b::a02:1", false}, // NAT64 of 10.2.0.1
	} {
		addr := netip.MustParseAddr(tt.addr)
		if got := listed(addr); got != tt.want {
			t.Errorf("%s with ranges listed: allowed = %t, want %t", tt.addr, got, tt.want)
		}
		if none(addr) {
			t.Errorf("%s with no range listed: allowed, want refused", tt.addr)
		}
	}
}

// TestAllowRanges_KeepsItsOwnRanges proves a caller that changes its slice
// afterwards does not change the rule.
func TestAllowRanges_KeepsItsOwnRanges(t *testing.T) {
	t.Parallel()
	ranges := mustRanges(t, "10.0.0.0/8")
	allow := AllowRanges(ranges, nil)
	ranges[0] = netip.MustParsePrefix("192.168.0.0/16")
	if !allow(netip.MustParseAddr("10.0.0.1")) || allow(netip.MustParseAddr("192.168.0.1")) {
		t.Error("the rule follows the caller's slice")
	}
}

func TestAllowRanges_NeverCalledInsideARange(t *testing.T) {
	t.Parallel()
	addrs := []string{
		"127.0.0.1", "127.255.255.254", "::1", // loopback
		"169.254.0.1", "169.254.169.254", "fe80::1", "fe80::1%eth0", // link-local
		"224.0.0.1", "239.255.255.255", "ff02::1", "ff02::1%eth0", // multicast
		"0.0.0.0", "::", // unspecified
		// Each metadata address, written out so that an entry lost from
		// metadataAddrs fails here.
		"fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "fd00:c1::a9fe:a9fe",
		"192.0.0.192", "100.100.100.200", "168.63.129.16", "fd00:42::42",
		"fd00:a9fe:a9fe::1", "fd00:ec2::254%eth0",
		"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::6464:64c8", // NAT64
		"2002:7f00:1::1", "2002:a9fe:a9fe::1", "2002:6464:64c8::1", // 6to4
	}
	for _, m := range metadataAddrs {
		if !slices.Contains(addrs, m.addr.String()) {
			t.Errorf("metadata address %s is not in this test", m.addr)
		}
	}
	allow := AllowRanges(everyAddress(), nil)
	for _, text := range addrs {
		addr := netip.MustParseAddr(text)
		if allow(addr) {
			t.Errorf("%s allowed, want refused", addr)
		}
		if addr.Is4() {
			if mapped := netip.AddrFrom16(addr.As16()); !mapped.Is4In6() || allow(mapped) {
				t.Errorf("%s allowed, want refused", mapped)
			}
		}
	}
	if allow(netip.Addr{}) {
		t.Error("the zero address is allowed, want refused")
	}
	// The same ranges do open every other reserved address.
	for _, addr := range []string{"10.0.0.1", "100.100.100.201", "fd00:ec2::1"} {
		if !allow(netip.MustParseAddr(addr)) {
			t.Errorf("%s refused, want allowed", addr)
		}
	}
}

func TestAllowRanges_RefusedFunctionWins(t *testing.T) {
	t.Parallel()
	own := []netip.Addr{
		netip.MustParseAddr("10.0.0.5"),
		netip.MustParseAddr("fd12::5"),
		netip.MustParseAddr("8.8.8.8"),
	}
	allow := AllowRanges(mustRanges(t, "10.0.0.0/8", "fd12::/16"), func(addr netip.Addr) bool {
		return slices.Contains(own, addr)
	})
	for addr, want := range map[string]bool{
		"10.0.0.5":        false,
		"::ffff:10.0.0.5": false,
		"fd12::5":         false,
		"fd12::5%eth0":    false,
		"8.8.8.8":         false,
		"10.0.0.6":        true,
		"fd12::6":         true,
		"8.8.4.4":         true,
	} {
		if got := allow(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: allowed = %t, want %t", addr, got, want)
		}
	}
	// A function that refuses nothing does not open what is never called.
	open := AllowRanges(everyAddress(), func(netip.Addr) bool { return false })
	if open(netip.MustParseAddr("127.0.0.1")) {
		t.Error("127.0.0.1 allowed, want refused")
	}
}

func TestParseRanges_ReservedRangesAccepted(t *testing.T) {
	t.Parallel()
	in := []string{
		"10.0.0.0/8", "172.16.0.0/12", "192.168.4.0/24", "192.168.4.7/32",
		"100.64.0.0/11", "198.18.0.0/15", "fd12:3456::/32", "2001:db8::/32",
	}
	got := mustRanges(t, in...)
	if len(got) != len(in) {
		t.Fatalf("got %d ranges, want %d", len(got), len(in))
	}
	for i, r := range got {
		if r.String() != in[i] {
			t.Errorf("range %d = %s, want %s", i, r, in[i])
		}
	}
	if empty := mustRanges(t); len(empty) != 0 {
		t.Errorf("no ranges parsed to %v", empty)
	}
}

// checkRefused proves ParseRanges refuses a list that holds text after a good
// range, returns no range, and names text and want in the error.
func checkRefused(t *testing.T, text, want string) *RangeNotPermittedError {
	t.Helper()
	got, err := ParseRanges([]string{"10.0.0.0/8", text})
	var refused *RangeNotPermittedError
	if !errors.As(err, &refused) {
		t.Errorf("ParseRanges(%q) = %v, %v, want a *RangeNotPermittedError", text, got, err)
		return nil
	}
	if got != nil {
		t.Errorf("ParseRanges(%q) returned ranges %v with its error", text, got)
	}
	if refused.Range != text || !strings.Contains(err.Error(), "range "+text+" ") {
		t.Errorf("ParseRanges(%q): error %q does not name the range", text, err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("ParseRanges(%q): error %q does not say %q", text, err, want)
	}
	return refused
}

func TestParseRanges_RefusesARangeOutsideReservedSpace(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"8.8.8.0/24",
		"8.8.8.8/32",
		"10.0.0.0/7", // 11.0.0.0/8 is public
		"172.0.0.0/11",
		"192.168.0.0/15",
		"2606:4700::/32",
		"2001:db8::/31",
	} {
		checkRefused(t, text, "not lie wholly inside reserved address space")
	}
}

func TestParseRanges_RefusesARangeThatHoldsLoopback(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"0.0.0.0/0", "127.0.0.0/8", "127.0.0.1/32", "::/0", "::1/128"} {
		checkRefused(t, text, "(loopback), which is never called")
	}
	for text, want := range map[string]string{
		"169.254.0.0/16":      "(link-local)",
		"fe80::/64":           "(link-local)",
		"224.0.0.0/4":         "(multicast)",
		"ff00::/8":            "(multicast)",
		"0.0.0.0/8":           "(unspecified)",
		"::/128":              "(unspecified)",
		"100.64.0.0/10":       "100.100.100.200/32 (cloud metadata)",
		"192.0.0.0/24":        "192.0.0.192/32 (cloud metadata)",
		"168.63.129.16/32":    "(cloud metadata)",
		"fd00:ec2::/32":       "(cloud metadata)",
		"64:ff9b::/96":        "(loopback, through NAT64)",
		"2002:a9fe::/32":      "(link-local, through 6to4)",
		"2002:6464:64c8::/48": "(cloud metadata, through 6to4)",
	} {
		checkRefused(t, text, want)
	}
}

func TestParseRanges_RefusesWhatIsNoNetwork(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"", "10.0.0.1", "10.0.0.0/33", "example.com/24", "fd12::%eth0/64"} {
		if refused := checkRefused(t, text, "not a network in CIDR form"); refused != nil && refused.Unwrap() == nil {
			t.Errorf("ParseRanges(%q) lost the parser's error", text)
		}
	}
	checkRefused(t, "10.1.2.3/8", "the network is 10.0.0.0/8")
	checkRefused(t, "::ffff:10.0.0.0/104", "in its IPv4 form")
}
