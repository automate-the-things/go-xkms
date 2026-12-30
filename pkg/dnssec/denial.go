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
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// errNSEC3Strict marks a denial made with NSEC3 records under a strict FIPS
// build. NSEC3 hashes with SHA-1, which the module refuses, so the proof
// cannot be checked: the lookup is indeterminate, never a denial.
var errNSEC3Strict = errors.New("dnssec: an NSEC3 denial cannot be checked under a strict FIPS build")

// NSEC3 parameters (RFC 5155, section 3.1).
const (
	nsec3OptOut = 0x01
	// nsec3HashLen is the length of a SHA-1 hash in base32hex.
	nsec3HashLen = 32
)

// denial is the NSEC and NSEC3 records of one response that the zone signed:
// what the zone proves does not exist. Each proof below returns nil when the
// records prove it. optOut is true when the proof rests on an NSEC3 record
// that opts out: an unsigned delegation may stand there, so what it denies is
// insecure and not a secure denial.
type denial struct {
	zone  string
	nsec  []*dns.NSEC
	nsec3 []*dns.NSEC3
	// skipped says why records of the response were not taken.
	skipped error
}

// newDenial collects the NSEC and NSEC3 records of msg's authority section
// that keys, the keys of zone, signed. A record expanded from a wildcard
// is not taken: it does not stand at the name it carries.
func newDenial(msg *dns.Msg, zone string, keys []*dns.DNSKEY, now time.Time) *denial {
	d := &denial{zone: zone}
	for _, rr := range msg.Ns {
		t := rr.Header().Rrtype
		if (t != dns.TypeNSEC && t != dns.TypeNSEC3) || !isIN(rr) {
			continue
		}
		owner := dns.CanonicalName(rr.Header().Name)
		sig, err := verifySet([]dns.RR{rr}, msg.Ns, keys, zone, now)
		if err == nil && int(sig.Labels) != ownerLabels(owner) {
			err = bogusf("the %s record at %s is expanded from a wildcard", dns.TypeToString[t], owner)
		}
		if err != nil {
			d.skipped = errors.Join(d.skipped, err)
			continue
		}
		switch r := rr.(type) {
		case *dns.NSEC:
			d.nsec = append(d.nsec, r)
		case *dns.NSEC3:
			if d.usable(r, owner) {
				d.nsec3 = append(d.nsec3, r)
			}
		}
	}
	return d
}

// usable reports whether an NSEC3 record is one the resolver reads: hash
// algorithm SHA-1, no flag but opt-out, directly under the zone, and with
// the parameters of the records before it (RFC 5155, section 8.2).
func (d *denial) usable(r *dns.NSEC3, owner string) bool {
	if r.Hash != dns.SHA1 || r.Flags&^nsec3OptOut != 0 || len(r.NextDomain) != nsec3HashLen ||
		owner == "." || parentName(owner) != d.zone || len(nsec3Label(r)) != nsec3HashLen {
		return false
	}
	return len(d.nsec3) == 0 ||
		(r.Iterations == d.nsec3[0].Iterations && strings.EqualFold(r.Salt, d.nsec3[0].Salt))
}

// prove runs the NSEC form of a proof, then the NSEC3 form, each only when
// the response holds such records.
func (d *denial) prove(what string, byNSEC func() error, byNSEC3 func() (bool, error)) (optOut bool, err error) {
	err = errors.New("no NSEC or NSEC3 record of the zone")
	if len(d.nsec) > 0 {
		if err = byNSEC(); err == nil {
			return false, nil
		}
	}
	if len(d.nsec3) > 0 {
		if strictFIPS() {
			return false, errNSEC3Strict
		}
		if optOut, err = byNSEC3(); err == nil {
			return optOut, nil
		}
	}
	if d.skipped != nil {
		err = fmt.Errorf("%w; not taken: %w", err, d.skipped)
	}
	return false, bogusf("zone %s does not prove that %s: %w", d.zone, what, err)
}

// nameError proves that name does not exist and that no wildcard answers
// for it.
func (d *denial) nameError(name string) (optOut bool, err error) {
	return d.prove(name+" does not exist", func() error {
		ce, err := d.nsecEncloser(name)
		if err != nil {
			return err
		}
		if _, err := d.nsecEncloser(wildcard(ce)); err != nil {
			return fmt.Errorf("the wildcard of %s: %w", ce, err)
		}
		return nil
	}, func() (bool, error) {
		ce, optOut, err := d.nsec3Encloser(name)
		if err != nil {
			return false, err
		}
		if d.nsec3Cover(wildcard(ce)) == nil {
			return false, fmt.Errorf("no NSEC3 record covers the wildcard of %s", ce)
		}
		return optOut, nil
	})
}

// noData proves that name has no records of qtype and no CNAME: at name
// itself, or at the wildcard that answers for it.
func (d *denial) noData(name string, qtype uint16) (optOut bool, err error) {
	return d.prove(name+" has no "+dns.TypeToString[qtype]+" records", func() error {
		if n := d.nsecMatch(name); n != nil {
			return lacksType(n.TypeBitMap, name, qtype)
		}
		if n := d.nsecCover(name); n != nil && emptyNonTerminal(n, name) {
			return nil
		}
		ce, err := d.nsecEncloser(name)
		if err != nil {
			return err
		}
		if n := d.nsecMatch(wildcard(ce)); n != nil {
			return lacksType(n.TypeBitMap, wildcard(ce), qtype)
		}
		return fmt.Errorf("no NSEC record at the wildcard of %s", ce)
	}, func() (bool, error) {
		if n := d.nsec3Match(name); n != nil {
			return false, lacksType(n.TypeBitMap, name, qtype)
		}
		ce, optOut, err := d.nsec3Encloser(name)
		if err != nil {
			return false, err
		}
		if n := d.nsec3Match(wildcard(ce)); n != nil {
			return optOut, lacksType(n.TypeBitMap, wildcard(ce), qtype)
		}
		// A zone that opts out may leave out the record of an unsigned
		// delegation, and of a name that exists only through one.
		if optOut {
			return true, nil
		}
		return false, fmt.Errorf("no NSEC3 record at the wildcard of %s", ce)
	})
}

// noCloser proves that name, answered by the wildcard of encloser, does not
// exist itself and that no closer name does.
func (d *denial) noCloser(name, encloser string) (optOut bool, err error) {
	return d.prove("no name is closer to "+name+" than the wildcard of "+encloser, func() error {
		ce, err := d.nsecEncloser(name)
		if err == nil && ce != encloser {
			err = fmt.Errorf("the closest name is %s", ce)
		}
		return err
	}, func() (bool, error) {
		n := d.nsec3Cover(lastLabels(name, dns.CountLabel(encloser)+1))
		if n == nil {
			return false, errors.New("no NSEC3 record covers the next closer name")
		}
		return n.Flags&nsec3OptOut != 0, nil
	})
}

// unsignedDelegation proves that child is a delegation with no DS record.
func (d *denial) unsignedDelegation(child string) error {
	delegates := func(types []uint16) error {
		if !slices.Contains(types, dns.TypeNS) || slices.Contains(types, dns.TypeSOA) {
			return errors.New("the name is not a delegation")
		}
		return lacksType(types, child, dns.TypeDS)
	}
	_, err := d.prove(child+" is an unsigned delegation", func() error {
		n := d.nsecMatch(child)
		if n == nil {
			return errors.New("no NSEC record at the name")
		}
		return delegates(n.TypeBitMap)
	}, func() (bool, error) {
		if n := d.nsec3Match(child); n != nil {
			return false, delegates(n.TypeBitMap)
		}
		_, optOut, err := d.nsec3Encloser(child)
		if err == nil && !optOut {
			err = errors.New("no NSEC3 record at the name, and the one that covers it does not opt out")
		}
		return optOut, err
	})
	return err
}

// lacksType reports why a type list at name does not prove that name has no
// records of qtype, or nil when it does. The list a delegating zone keeps at
// a delegation speaks for DS only, and the list at a zone's apex never
// speaks for DS, which the parent holds (RFC 6840, section 4).
func lacksType(types []uint16, name string, qtype uint16) error {
	has := func(t uint16) bool { return slices.Contains(types, t) }
	switch {
	case has(qtype):
		return fmt.Errorf("%s has %s records", name, dns.TypeToString[qtype])
	case has(dns.TypeCNAME):
		return fmt.Errorf("%s has a CNAME record", name)
	case qtype == dns.TypeDS && has(dns.TypeSOA) && name != ".":
		return fmt.Errorf("the record at %s is the child zone's, not the parent's", name)
	case qtype != dns.TypeDS && delegatesOnly(types):
		return fmt.Errorf("the record at %s is the parent zone's, not the child's", name)
	}
	return nil
}

// delegatesOnly reports whether a type list is that of a delegation, seen
// from the delegating zone.
func delegatesOnly(types []uint16) bool {
	return slices.Contains(types, dns.TypeNS) && !slices.Contains(types, dns.TypeSOA)
}

// speaksBelow reports whether the zone holds the names under the owner of a
// type list: not under a delegation, nor under a DNAME record.
func speaksBelow(types []uint16) bool {
	return !delegatesOnly(types) && !slices.Contains(types, dns.TypeDNAME)
}

// nsecMatch returns the NSEC record at name, or nil.
func (d *denial) nsecMatch(name string) *dns.NSEC {
	for _, n := range d.nsec {
		if ownerIs(n, name) {
			return n
		}
	}
	return nil
}

// nsecCover returns an NSEC record that spans name, or nil: name sorts after
// its owner and before its next name, or its next name is the apex, which
// ends the zone.
func (d *denial) nsecCover(name string) *dns.NSEC {
	if !dns.IsSubDomain(d.zone, name) {
		return nil
	}
	for _, n := range d.nsec {
		owner, next := dns.CanonicalName(n.Hdr.Name), dns.CanonicalName(n.NextDomain)
		if compareNames(owner, name) >= 0 || (next != d.zone && compareNames(name, next) >= 0) {
			continue
		}
		if dns.IsSubDomain(owner, name) && !speaksBelow(n.TypeBitMap) {
			continue
		}
		return n
	}
	return nil
}

// emptyNonTerminal reports whether n, which covers name, shows that name
// exists with no records of its own: the next name is under it.
func emptyNonTerminal(n *dns.NSEC, name string) bool {
	return dns.IsSubDomain(name, dns.CanonicalName(n.NextDomain))
}

// nsecEncloser proves that name does not exist and returns the closest name
// above it that does: the longest one it shares with either end of the NSEC
// record that covers it.
func (d *denial) nsecEncloser(name string) (string, error) {
	n := d.nsecCover(name)
	if n == nil {
		return "", fmt.Errorf("no NSEC record covers %s", name)
	}
	if emptyNonTerminal(n, name) {
		return "", fmt.Errorf("%s exists: %s is under it", name, n.NextDomain)
	}
	shared := max(dns.CompareDomainName(name, dns.CanonicalName(n.Hdr.Name)),
		dns.CompareDomainName(name, dns.CanonicalName(n.NextDomain)))
	return lastLabels(name, shared), nil
}

// nsec3Label returns the hash an NSEC3 record stands at, in upper case.
func nsec3Label(n *dns.NSEC3) string {
	label, _, _ := strings.Cut(n.Hdr.Name, ".")
	return strings.ToUpper(label)
}

// nsec3Hash hashes name with the parameters the records share.
func (d *denial) nsec3Hash(name string) string {
	return dns.HashName(name, dns.SHA1, d.nsec3[0].Iterations, d.nsec3[0].Salt)
}

// nsec3Match returns the NSEC3 record at name's hash, or nil.
func (d *denial) nsec3Match(name string) *dns.NSEC3 {
	h := d.nsec3Hash(name)
	for _, n := range d.nsec3 {
		if h != "" && nsec3Label(n) == h {
			return n
		}
	}
	return nil
}

// nsec3Cover returns an NSEC3 record that spans name's hash, or nil. The
// base32hex form sorts as the hash does.
func (d *denial) nsec3Cover(name string) *dns.NSEC3 {
	h := d.nsec3Hash(name)
	if h == "" {
		return nil
	}
	for _, n := range d.nsec3 {
		owner, next := nsec3Label(n), strings.ToUpper(n.NextDomain)
		inside := owner < h && h < next
		if owner >= next { // the last record of the zone
			inside = h > owner || h < next
		}
		if inside {
			return n
		}
	}
	return nil
}

// nsec3Encloser proves that name does not exist (RFC 5155, section 8.3): it
// returns the closest name above it that does, by the record at that name's
// hash, and requires a record that covers the next closer name.
func (d *denial) nsec3Encloser(name string) (encloser string, optOut bool, err error) {
	if !dns.IsSubDomain(d.zone, name) {
		return "", false, fmt.Errorf("%s is not in the zone", name)
	}
	if d.nsec3Match(name) != nil {
		return "", false, fmt.Errorf("%s exists", name)
	}
	for next := name; next != d.zone; next = parentName(next) {
		ce := parentName(next)
		m := d.nsec3Match(ce)
		if m == nil {
			continue
		}
		if !speaksBelow(m.TypeBitMap) {
			return "", false, fmt.Errorf("the zone does not hold the names under %s", ce)
		}
		c := d.nsec3Cover(next)
		if c == nil {
			return "", false, fmt.Errorf("no NSEC3 record covers %s", next)
		}
		return ce, c.Flags&nsec3OptOut != 0, nil
	}
	return "", false, fmt.Errorf("no NSEC3 record at a name above %s", name)
}

// wildcard returns the wildcard name directly under name.
func wildcard(name string) string {
	if name == "." {
		return "*."
	}
	return "*." + name
}

// lastLabels returns the last n labels of name.
func lastLabels(name string, n int) string {
	labels := dns.SplitDomainName(name)
	return dns.Fqdn(strings.Join(labels[len(labels)-min(n, len(labels)):], "."))
}

// compareNames orders two names as RFC 4034 (section 6.1) does: label by
// label from the root, each label as its bytes in lower case.
func compareNames(a, b string) int {
	la, lb := wireLabels(a), wireLabels(b)
	for i := 1; i <= min(len(la), len(lb)); i++ {
		if c := bytes.Compare(la[len(la)-i], lb[len(lb)-i]); c != 0 {
			return c
		}
	}
	return len(la) - len(lb)
}

// wireLabels returns name's labels as bytes, escapes read, in lower case.
func wireLabels(name string) [][]byte {
	wire := make([]byte, 256)
	n, err := dns.PackDomainName(dns.CanonicalName(name), wire, 0, nil, false)
	if err != nil {
		return nil
	}
	var labels [][]byte
	for off := 0; off < n && wire[off] != 0; off += int(wire[off]) + 1 {
		labels = append(labels, wire[off+1:off+1+int(wire[off])])
	}
	return labels
}
