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
	"net/netip"
	"slices"
)

// neverCalled is every range AllowRanges refuses whatever is listed: the
// classes of neverCalledClasses, the addresses of metadataAddrs, and the
// NAT64 and 6to4 forms of the IPv4 ones among them.
var neverCalled = neverCalledPrefixes()

// neverCalledPrefixes builds neverCalled.
func neverCalledPrefixes() []namedPrefix {
	all := slices.Clone(neverCalledClasses)
	for _, m := range metadataAddrs {
		all = append(all, namedPrefix{netip.PrefixFrom(m.addr, m.addr.BitLen()), "cloud metadata"})
	}
	for _, p := range slices.Clone(all) {
		if p.prefix.Addr().Is4() {
			all = append(all,
				namedPrefix{nat64Prefix(p.prefix), p.name + ", through NAT64"},
				namedPrefix{sixToFourPrefix(p.prefix), p.name + ", through 6to4"})
		}
	}
	return all
}

// nat64Prefix is the range whose addresses carry those of the IPv4 range p
// under the well-known NAT64 prefix 64:ff9b::/96 (RFC 6052 section 2.2).
func nat64Prefix(p netip.Prefix) netip.Prefix {
	ip4 := p.Addr().As4()
	ip6 := netip.MustParseAddr("64:ff9b::").As16()
	copy(ip6[12:], ip4[:])
	return netip.PrefixFrom(netip.AddrFrom16(ip6), 96+p.Bits())
}

// sixToFourPrefix is the range whose addresses carry those of the IPv4 range
// p under the 6to4 prefix 2002::/16 (RFC 3056 section 2).
func sixToFourPrefix(p netip.Prefix) netip.Prefix {
	ip4 := p.Addr().As4()
	ip6 := netip.MustParseAddr("2002::").As16()
	copy(ip6[2:], ip4[:])
	return netip.PrefixFrom(netip.AddrFrom16(ip6), 16+p.Bits())
}

// AllowRanges returns the AllowFunc for a caller whose operator lists the
// reserved networks it may call. In this order:
//
//   - an address refused reports true for is refused, public or not; a nil
//     refused reports none;
//   - a loopback, link-local, multicast, unspecified or cloud metadata
//     address is refused, also when a range holds it;
//   - a public address, one ReservedAddr does not report, is allowed;
//   - a reserved address is allowed only when one of ranges holds it.
//
// An IPv4-mapped IPv6 address is judged by the IPv4 address it carries, and
// the zone of an IPv6 address is ignored; refused receives the address in
// that form. An IPv4 address behind the well-known NAT64 prefix or 6to4 that
// is never called is refused in that form too. The local-use NAT64 prefix
// 64:ff9b:1::/48 has no fixed place for the IPv4 address, so a range listed
// there opens all that its translator reaches.
//
// ranges come from ParseRanges, which refuses a range that could not act.
func AllowRanges(ranges []netip.Prefix, refused func(netip.Addr) bool) AllowFunc {
	ranges = slices.Clone(ranges)
	return func(addr netip.Addr) bool {
		if !addr.IsValid() {
			return false
		}
		addr = addr.Unmap().WithZone("")
		if refused != nil && refused(addr) {
			return false
		}
		for _, never := range neverCalled {
			if never.prefix.Contains(addr) {
				return false
			}
		}
		if !ReservedAddr(addr) {
			return true
		}
		for _, r := range ranges {
			if r.Contains(addr) {
				return true
			}
		}
		return false
	}
}

// rangeError is the error of ParseRanges for a range that an operator may not
// list.
type rangeError struct {
	// text is the range as it was given.
	text string
	// reason says why it is refused.
	reason string
	// err is the parser's error when text is not a network in CIDR form.
	err error
}

// Error implements the error interface.
func (e *rangeError) Error() string {
	msg := "netguard: range " + e.text + " not permitted: " + e.reason
	if e.err != nil {
		msg += ": " + e.err.Error()
	}
	return msg
}

// Unwrap returns the parser's error, if any.
func (e *rangeError) Unwrap() error {
	return e.err
}

// ParseRanges parses the networks an operator lists for AllowRanges, each in
// CIDR form. It refuses the whole list with an error that names the range and
// the reason, for the first range that
//
//   - is not a network in CIDR form, or has address bits set after its
//     prefix length, as 10.1.2.3/8 has;
//   - touches an address AllowRanges never allows; or
//   - does not lie wholly inside reserved address space, where listing it
//     would say nothing.
func ParseRanges(ranges []string) ([]netip.Prefix, error) {
	parsed := make([]netip.Prefix, 0, len(ranges))
	for _, text := range ranges {
		r, err := netip.ParsePrefix(text)
		if err != nil {
			return nil, &rangeError{text: text, reason: "not a network in CIDR form", err: err}
		}
		if reason := rangeRefusal(r); reason != "" {
			return nil, &rangeError{text: text, reason: reason}
		}
		parsed = append(parsed, r)
	}
	return parsed, nil
}

// rangeRefusal says why r may not be listed, or returns "" when it may.
func rangeRefusal(r netip.Prefix) string {
	if r.Addr().Is4In6() {
		return "write an IPv4 network in its IPv4 form"
	}
	if masked := r.Masked(); masked != r {
		return "address bits are set after the prefix length; the network is " + masked.String()
	}
	for _, never := range neverCalled {
		if never.prefix.Overlaps(r) {
			return "it touches " + never.prefix.String() + " (" + never.name + "), which is never called"
		}
	}
	for _, reserved := range reservedPrefixes {
		if reserved.Bits() <= r.Bits() && reserved.Contains(r.Addr()) {
			return ""
		}
	}
	return "it does not lie wholly inside reserved address space"
}
