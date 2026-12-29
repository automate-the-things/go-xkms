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
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// testNet is a set of authoritative test servers on loopback addresses
// (127.0.0.0/8), all on one port, so a walker asks them as it asks servers
// on port 53. Each address listens on UDP and TCP.
type testNet struct {
	t     *testing.T
	port  int
	conns map[string]net.PacketConn
	lns   map[string]net.Listener
}

// newTestNet binds UDP and TCP on one free port at every address in ips.
func newTestNet(t *testing.T, ips ...string) *testNet {
	t.Helper()
	for attempt := 0; attempt < 20; attempt++ {
		n := &testNet{t: t, conns: map[string]net.PacketConn{}, lns: map[string]net.Listener{}}
		probe, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("probe port: %v", err)
		}
		n.port = probe.LocalAddr().(*net.UDPAddr).Port
		_ = probe.Close()
		if n.bind(ips) {
			t.Cleanup(n.close)
			return n
		}
		n.close()
	}
	t.Fatal("no free port on every loopback address")
	return nil
}

func (n *testNet) bind(ips []string) bool {
	for _, ip := range ips {
		addr := net.JoinHostPort(ip, strconv.Itoa(n.port))
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return false
		}
		n.conns[ip] = pc
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return false
		}
		n.lns[ip] = ln
	}
	return true
}

func (n *testNet) close() {
	for _, pc := range n.conns {
		_ = pc.Close()
	}
	for _, ln := range n.lns {
		_ = ln.Close()
	}
}

// serve answers queries to ip with h, over UDP and TCP. An address bound
// and never served takes queries and never answers.
func (n *testNet) serve(ip string, h dns.Handler) {
	n.t.Helper()
	pc, ln := n.conns[ip], n.lns[ip]
	if pc == nil {
		n.t.Fatalf("address %s is not bound", ip)
	}
	for _, srv := range []*dns.Server{
		{PacketConn: pc, Handler: h},
		{Listener: ln, Handler: h},
	} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		n.t.Cleanup(func() { _ = srv.Shutdown() })
	}
}

// walker returns a walker that starts at the root server at rootIP, with
// short timeouts.
func (n *testNet) walker(rootIP string) *walker {
	w := newWalker([]nameServer{{name: "a.root.test.", addrs: []netip.Addr{netip.MustParseAddr(rootIP)}}})
	w.port = uint16(n.port)
	w.queryTimeout = 300 * time.Millisecond
	w.lookupTime = 5 * time.Second
	return w
}

// testZone is one zone served authoritatively: its records, with the NS
// records of its delegations and their addresses.
type testZone struct {
	origin string
	rrs    []dns.RR
}

// newTestZone parses records, each in zone-file form with a full owner name.
func newTestZone(t *testing.T, origin string, records ...string) *testZone {
	t.Helper()
	z := &testZone{origin: origin}
	for _, s := range records {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatalf("record %q: %v", s, err)
		}
		z.rrs = append(z.rrs, rr)
	}
	return z
}

// find returns the records at name of type qtype.
func (z *testZone) find(name string, qtype uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range z.rrs {
		if rr.Header().Rrtype == qtype && ownerIs(rr, name) {
			out = append(out, rr)
		}
	}
	return out
}

func (z *testZone) exists(name string) bool {
	for _, rr := range z.rrs {
		if dns.IsSubDomain(name, dns.CanonicalName(rr.Header().Name)) {
			return true
		}
	}
	return false
}

// cut returns the delegation at or above name, below the origin, or "".
func (z *testZone) cut(name string) string {
	best := ""
	for _, rr := range z.rrs {
		owner := dns.CanonicalName(rr.Header().Name)
		if rr.Header().Rrtype == dns.TypeNS && owner != z.origin &&
			dns.IsSubDomain(owner, name) && len(owner) > len(best) {
			best = owner
		}
	}
	return best
}

func (z *testZone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	q := r.Question[0]
	name := dns.CanonicalName(q.Name)
	// A delegation's DS records are the delegating zone's: DS at the cut is
	// answered here, with authority.
	if cut := z.cut(name); cut != "" && (q.Qtype != dns.TypeDS || cut != name) {
		m.Ns = z.find(cut, dns.TypeNS)
		for _, rr := range m.Ns {
			target := rr.(*dns.NS).Ns
			m.Extra = append(m.Extra, z.find(target, dns.TypeA)...)
			m.Extra = append(m.Extra, z.find(target, dns.TypeAAAA)...)
		}
		_ = w.WriteMsg(m)
		return
	}
	m.Authoritative = true
	if m.Answer = z.find(name, q.Qtype); len(m.Answer) == 0 {
		m.Answer = z.find(name, dns.TypeCNAME)
	}
	if len(m.Answer) == 0 && !z.exists(name) {
		m.Rcode = dns.RcodeNameError
	}
	_ = w.WriteMsg(m)
}

// counted counts the queries h gets over UDP and over TCP.
type counted struct {
	h        dns.Handler
	udp, tcp atomic.Int32
}

func (c *counted) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		c.tcp.Add(1)
	} else {
		c.udp.Add(1)
	}
	c.h.ServeDNS(w, r)
}

// truncating answers every UDP query with an empty truncated response and
// passes TCP queries to h.
type truncating struct{ h dns.Handler }

func (tr truncating) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		tr.h.ServeDNS(w, r)
		return
	}
	m := new(dns.Msg)
	m.SetReply(r)
	m.Truncated = true
	_ = w.WriteMsg(m)
}

// rcodeOnly answers every query with rcode and nothing else.
type rcodeOnly int

func (rc rcodeOnly) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetRcode(r, int(rc))
	_ = w.WriteMsg(m)
}

// silent takes queries and never answers.
type silent struct{}

func (silent) ServeDNS(dns.ResponseWriter, *dns.Msg) {}

// halfServing serves zones, child among them, and gives child's NS records
// with their addresses, but fails for the NS records of any name below
// child: only child's own server answers those.
type halfServing struct {
	zones multiZone
	child *testZone
}

func (hs halfServing) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	name := dns.CanonicalName(r.Question[0].Name)
	if r.Question[0].Qtype != dns.TypeNS || !dns.IsSubDomain(hs.child.origin, name) {
		hs.zones.ServeDNS(w, r)
		return
	}
	if name != hs.child.origin {
		rcodeOnly(dns.RcodeServerFailure).ServeDNS(w, r)
		return
	}
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.Answer = hs.child.find(name, dns.TypeNS)
	for _, rr := range m.Answer {
		m.Extra = append(m.Extra, hs.child.find(rr.(*dns.NS).Ns, dns.TypeA)...)
	}
	_ = w.WriteMsg(m)
}

// multiZone serves several zones from one address, as an authoritative server
// that hosts a zone and a zone below it: a query is answered from the zone
// nearest above its name, so a name in the lower zone is answered with no
// referral from the upper one. DS records, a delegation's, are answered from
// the zone nearest above the name's parent. A name in none of the zones is
// refused.
type multiZone []*testZone

func (mz multiZone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	i := nearestZone(r.Question[0], len(mz), func(i int) string { return mz[i].origin })
	if i < 0 {
		rcodeOnly(dns.RcodeRefused).ServeDNS(w, r)
		return
	}
	mz[i].ServeDNS(w, r)
}

// nearestZone returns which of n zones answers q: the one nearest above the
// name asked, for DS the one nearest above its parent, or -1.
func nearestZone(q dns.Question, n int, origin func(int) string) int {
	name := dns.CanonicalName(q.Name)
	if q.Qtype == dns.TypeDS {
		name = parentName(name)
	}
	best := -1
	for i := range n {
		if dns.IsSubDomain(origin(i), name) && (best < 0 || dns.CountLabel(origin(i)) > dns.CountLabel(origin(best))) {
			best = i
		}
	}
	return best
}
