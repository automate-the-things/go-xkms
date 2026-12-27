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
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// signedZone is a testZone that signs what it answers with every one of its
// keys, and proves what it does not have with NSEC records, or NSEC3 records
// when hashed. With no key it is an unsigned zone.
type signedZone struct {
	*testZone
	t    testing.TB
	keys []*testKey
	// at is the time the signatures are made valid around.
	at     time.Time
	hashed bool
	// optOut leaves unsigned delegations out of the NSEC3 records, which
	// all say so.
	optOut bool
	// edit changes a response before it is sent, as an attacker would.
	edit func(q dns.Question, m *dns.Msg)
}

// newSignedZone returns the zone origin with records, signed by keys.
func newSignedZone(t *testing.T, origin string, keys []*testKey, records ...string) *signedZone {
	t.Helper()
	z := &signedZone{t: t, keys: keys, at: time.Now(), testZone: newTestZone(t, origin, append(records,
		origin+" 3600 IN SOA ns.test. admin.test. 1 3600 600 86400 300")...)}
	for _, k := range keys {
		z.rrs = append(z.rrs, k.dnskey)
	}
	return z
}

// delegate adds a DS record of digest type digest for each of keys at child.
func (z *signedZone) delegate(child string, digest uint8, keys ...*testKey) {
	for _, k := range keys {
		ds := k.dnskey.ToDS(digest)
		ds.Hdr = dns.RR_Header{Name: child, Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 3600}
		z.rrs = append(z.rrs, ds)
	}
}

// signed returns rrset and its signatures, both renamed to name.
func (z *signedZone) signed(rrset []dns.RR, name string) []dns.RR {
	var out []dns.RR
	if len(rrset) == 0 {
		return nil
	}
	for _, rr := range rrset {
		out = append(out, dns.Copy(rr))
	}
	for _, k := range z.keys {
		out = append(out, k.signRRset(z.t, rrset, z.at))
	}
	for _, rr := range out {
		rr.Header().Name = name
	}
	return out
}

// encloser returns the closest name at or above name that exists, and the
// name under it that does not.
func (z *signedZone) encloser(name string) (ce, next string) {
	for ce = name; !z.exists(ce); ce = parentName(ce) {
		next = ce
	}
	return ce, next
}

// owners returns the names a denial record stands at, each with its types.
func (z *signedZone) owners() map[string][]uint16 {
	out := map[string][]uint16{}
	for _, rr := range z.rrs {
		name := dns.CanonicalName(rr.Header().Name)
		cut := z.cut(name)
		if cut != "" && cut != name {
			continue
		}
		unsigned := cut != "" && len(z.find(name, dns.TypeDS)) == 0
		if unsigned && z.optOut {
			continue
		}
		if !slices.Contains(out[name], rr.Header().Rrtype) {
			out[name] = append(out[name], rr.Header().Rrtype)
		}
		if !z.hashed {
			continue
		}
		for up := name; up != z.origin; up = parentName(up) {
			out[up] = append(out[up], nil...)
		}
	}
	for name, types := range out {
		if !z.hashed {
			types = append(types, dns.TypeNSEC)
		}
		if len(types) > 0 {
			types = append(types, dns.TypeRRSIG)
		}
		slices.Sort(types)
		out[name] = types
	}
	return out
}

const testSalt = "AABB"

// denialAt returns the signed denial record at name, or the one that covers
// it.
func (z *signedZone) denialAt(name string) []dns.RR {
	owners := z.owners()
	key := func(n string) string { return n }
	order := compareNames
	if z.hashed {
		key = func(n string) string { return dns.HashName(n, dns.SHA1, 2, testSalt) }
		order = strings.Compare
	}
	byKey := map[string][]uint16{}
	var keys []string
	for n, types := range owners {
		byKey[key(n)] = types
		keys = append(keys, key(n))
	}
	slices.SortFunc(keys, order)
	at := len(keys) - 1
	for i, k := range keys {
		if order(k, key(name)) <= 0 {
			at = i
		}
	}
	if order(keys[0], key(name)) > 0 {
		at = len(keys) - 1
	}
	next := keys[(at+1)%len(keys)]
	h := dns.RR_Header{Name: keys[at], Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300}
	var rr dns.RR = &dns.NSEC{Hdr: h, NextDomain: next, TypeBitMap: byKey[keys[at]]}
	if z.hashed {
		h.Name, h.Rrtype = strings.ToLower(keys[at])+"."+strings.TrimPrefix(z.origin, "."), dns.TypeNSEC3
		n := &dns.NSEC3{Hdr: h, Hash: dns.SHA1, Iterations: 2, SaltLength: 2, Salt: testSalt,
			HashLength: 20, NextDomain: next, TypeBitMap: byKey[keys[at]]}
		if z.optOut {
			n.Flags = nsec3OptOut
		}
		rr = n
	}
	return z.signed([]dns.RR{rr}, h.Name)
}

// denials returns the records that prove what name does not have.
func (z *signedZone) denials(name string) []dns.RR {
	if len(z.keys) == 0 {
		return nil
	}
	names := []string{name}
	if ce, next := z.encloser(name); next != "" {
		names = []string{ce, next, wildcard(ce)}
	} else if z.optOut {
		// An unsigned delegation, or a name that exists only through one,
		// has no record of its own (RFC 5155, sections 7.1 and 7.2.4).
		owners := z.owners()
		has := func(n string) bool { _, ok := owners[n]; return ok }
		for ce = name; !has(ce); ce = parentName(ce) {
			next = ce
		}
		if next != "" {
			names = []string{ce, next}
		}
	}
	var out []dns.RR
	seen := map[string]bool{}
	for _, n := range names {
		rrs := z.denialAt(n)
		if owner := rrs[0].Header().Name; !seen[owner] {
			seen[owner] = true
			out = append(out, rrs...)
		}
	}
	return out
}

func (z *signedZone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	q := r.Question[0]
	name := dns.CanonicalName(q.Name)
	if cut := z.cut(name); cut != "" && (q.Qtype != dns.TypeDS || cut != name) {
		z.testZone.ServeDNS(w, r)
		return
	}
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	from := name
	ce, next := z.encloser(name)
	if next != "" {
		from = wildcard(ce)
		if d := z.find(ce, dns.TypeDNAME); len(d) > 0 {
			target := strings.TrimSuffix(name, ce) + d[0].(*dns.DNAME).Target
			m.Answer = append(z.signed(d, ce), &dns.CNAME{
				Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 3600},
				Target: target,
			})
		}
	}
	if len(m.Answer) == 0 {
		if m.Answer = z.signed(z.find(from, q.Qtype), name); len(m.Answer) == 0 {
			m.Answer = z.signed(z.find(from, dns.TypeCNAME), name)
		}
		if len(m.Answer) == 0 && next != "" && !z.exists(from) {
			m.Rcode = dns.RcodeNameError
		}
		if len(m.Answer) == 0 || next != "" {
			m.Ns = z.denials(name)
		}
	}
	if z.edit != nil {
		z.edit(q, m)
	}
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp && m.Len() > udpSize {
		m.Answer, m.Ns, m.Truncated = nil, nil, true
	}
	_ = w.WriteMsg(m)
}

// signedZones serves several zones from one address, as multiZone does.
type signedZones []*signedZone

func (sz signedZones) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	i := nearestZone(r.Question[0], len(sz), func(i int) string { return sz[i].origin })
	if i < 0 {
		rcodeOnly(dns.RcodeRefused).ServeDNS(w, r)
		return
	}
	sz[i].ServeDNS(w, r)
}

// signedTree is a signed test zone tree: a root on one server, and every
// zone below it on another, so sub. and plain. below are found inside one
// server.
//
//	signed.        NSEC: www, alias (CNAME www), *.wild, a.ent, moved
//	               (DNAME signed.); delegates sub. (signed), plain. and
//	               d.gap. (not)
//	hashed.        the same with NSEC3
//	optout.        the same with NSEC3 that opts out
//	unsigned.      delegated with no DS record
//	bogus.         www is changed after it is signed
type signedTree struct {
	// mu is held while a server answers and while a test changes a zone.
	mu      sync.Mutex
	net     *testNet
	rootKey *testKey
	root    *signedZone
	zones   map[string]*signedZone
}

func newSignedTree(t *testing.T, alg *sigAlgorithm) *signedTree {
	t.Helper()
	tr := &signedTree{
		net:     newTestNet(t, "127.0.0.2", "127.0.0.3"),
		rootKey: newTestKey(t, ".", alg),
		zones:   map[string]*signedZone{},
	}
	tr.root = newSignedZone(t, ".", []*testKey{tr.rootKey})
	var all signedZones
	add := func(parent *signedZone, origin string, keys []*testKey, records ...string) *signedZone {
		z := newSignedZone(t, origin, keys, append(records, origin+" 3600 IN NS ns.unsigned.")...)
		ns, _ := dns.NewRR(origin + " 3600 IN NS ns.unsigned.")
		parent.rrs = append(parent.rrs, ns)
		parent.delegate(origin, dns.SHA256, keys...)
		tr.zones[origin] = z
		all = append(all, z)
		return z
	}
	key := func(zone string) []*testKey { return []*testKey{newTestKey(t, zone, alg)} }
	www := func(zone string) string { return "www." + zone + " 3600 IN A 192.0.2.1" }
	for _, o := range []string{"signed.", "hashed.", "optout."} {
		z := add(tr.root, o, key(o), www(o),
			"alias."+o+" 3600 IN CNAME www."+o,
			"*.wild."+o+" 3600 IN A 192.0.2.1",
			"a.ent."+o+" 3600 IN A 192.0.2.1",
			"moved."+o+" 3600 IN DNAME "+o)
		z.hashed, z.optOut = o != "signed.", o == "optout."
		add(z, "sub."+o, key("sub."+o), www("sub."+o))
		add(z, "plain."+o, nil, www("plain."+o))
		add(z, "d.gap."+o, nil, www("d.gap."+o))
	}
	add(tr.root, "unsigned.", nil, www("unsigned."))
	glue, _ := dns.NewRR("ns.unsigned. 3600 IN A 127.0.0.3")
	tr.root.rrs = append(tr.root.rrs, glue)
	tr.zones["unsigned."].rrs = append(tr.zones["unsigned."].rrs, glue)
	add(tr.root, "bogus.", key("bogus."), www("bogus.")).edit = func(_ dns.Question, m *dns.Msg) {
		for _, rr := range m.Answer {
			if a, ok := rr.(*dns.A); ok {
				a.A = net.IPv4(192, 0, 2, 66)
			}
		}
	}
	tr.net.serve("127.0.0.2", tr.locked(tr.root))
	tr.net.serve("127.0.0.3", tr.locked(all))
	return tr
}

// locked returns h answering one query at a time, and none during a change.
func (tr *signedTree) locked(h dns.Handler) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		h.ServeDNS(w, r)
	})
}

// change runs f, which may change any zone of the tree, while no server
// answers.
func (tr *signedTree) change(f func()) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	f()
}

// validator returns a validator that holds the test root's key.
func (tr *signedTree) validator() *validator {
	w := tr.net.walker("127.0.0.2")
	w.queryTimeout, w.lookupTime = 2*time.Second, 20*time.Second
	v := newValidator(w.roots, []*dns.DNSKEY{tr.rootKey.dnskey})
	v.walker = w
	return v
}
