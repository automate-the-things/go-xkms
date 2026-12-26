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
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// nameServer is one name server of a zone: its name and the addresses known
// for it. A server with no address has its name resolved when it is tried.
type nameServer struct {
	name  string
	addrs []netip.Addr
}

// zoneCut is one zone a walk passed through: its name and its servers.
type zoneCut struct {
	zone    string
	servers []nameServer
}

// walker is the iterative resolver's walk: from the servers it starts at to
// the zone that answers, following each delegation. It validates nothing;
// the validating resolver is built on it.
type walker struct {
	// roots are the servers of the zone the walk starts at, the root zone.
	roots []nameServer
	// port is the port every server is asked on: 53, or a test's port.
	port uint16
	// queryTimeout bounds one query to one address.
	queryTimeout time.Duration
	// lookupTime bounds one lookup.
	lookupTime time.Duration
}

// newWalker returns a walker that starts at roots, the root zone's servers.
func newWalker(roots []nameServer) *walker {
	return &walker{
		roots:        roots,
		port:         53,
		queryTimeout: queryTimeout,
		lookupTime:   maxLookupTime,
	}
}

// walkResult is what one unvalidated lookup found.
type walkResult struct {
	// qname and qtype are the question asked.
	qname string
	qtype uint16
	// name is the name that answered: qname, or the target of the last
	// CNAME followed.
	name string
	// rcode is dns.RcodeSuccess or dns.RcodeNameError.
	rcode int
	// answer holds the records of qtype at name; empty for a name error or
	// a name with no records of qtype.
	answer []dns.RR
	// redirections are the CNAME records followed, in order.
	redirections []*dns.CNAME
	// msg is the response that ended the walk.
	msg *dns.Msg
	// cuts are the zones the last walk passed through, the root first and
	// the zone that answered last.
	cuts []zoneCut
}

// lookupState is the work one lookup has spent.
type lookupState struct {
	queries int
	depth   int
	// redirections are the CNAME records followed in the whole lookup, the
	// lookups of server names included, so a nested lookup never starts
	// the count again.
	redirections int
}

// lookup resolves qname and qtype from the root. An error is always
// indeterminate (errors.Is(err, errIndeterminate)) unless qname is not a
// domain name: no error reads as an answer that the name does not exist.
func (w *walker) lookup(ctx context.Context, qname string, qtype uint16) (*walkResult, error) {
	if _, ok := dns.IsDomainName(qname); !ok || qname == "" {
		return nil, fmt.Errorf("dnssec: %q is not a domain name", qname)
	}
	qname = dns.CanonicalName(qname)
	ctx, cancel := context.WithTimeoutCause(ctx, w.lookupTime, &limitError{limit: limitTime})
	defer cancel()
	res, err := w.resolve(ctx, &lookupState{}, qname, qtype, nil)
	if err != nil {
		return nil, &indeterminateError{
			reason: fmt.Sprintf("lookup of %s %s", qname, dns.TypeToString[qtype]),
			err:    err,
		}
	}
	return res, nil
}

// resolve walks to qname and follows each CNAME the answering zone gives, up
// to maxRedirections in the whole lookup. Each CNAME target is walked from
// the root again, so no record is taken from a zone that is not its own.
// check, when not nil, is given each walk and the CNAME record it is to
// follow, nil for the last; its error ends the lookup.
func (w *walker) resolve(ctx context.Context, st *lookupState, qname string, qtype uint16, check func(*walkResult, *dns.CNAME) error) (*walkResult, error) {
	var chain []*dns.CNAME
	name := qname
	for {
		res, err := w.walk(ctx, st, name, qtype)
		if err != nil {
			return nil, err
		}
		cname := cnameAt(res, name)
		if check != nil {
			if err := check(res, cname); err != nil {
				return nil, err
			}
		}
		if cname == nil {
			res.qname = qname
			res.redirections = chain
			return res, nil
		}
		if st.redirections == maxRedirections {
			return nil, &limitError{limit: limitRedirections}
		}
		st.redirections++
		chain = append(chain, cname)
		name = dns.CanonicalName(cname.Target)
	}
}

// cnameAt returns the CNAME record at name in an answer that holds no record
// of the type asked, or nil.
func cnameAt(res *walkResult, name string) *dns.CNAME {
	if res.qtype == dns.TypeCNAME || len(res.answer) > 0 {
		return nil
	}
	for _, rr := range res.msg.Answer {
		if c, ok := rr.(*dns.CNAME); ok && isIN(rr) && ownerIs(rr, name) {
			return c
		}
	}
	return nil
}

// walk asks the root's servers for qname and qtype and follows each
// referral to the zone whose server answers. A server that serves a zone and
// a zone below it answers, or refers, across the cut between them, so before
// a response is taken the walk looks for such a cut (hiddenCut) and, when it
// finds one, asks again from the lower zone: every zone cut down to the
// answer is in the result. The search covers the names above a referral's
// child zone, and the names down to the name asked for an answer; for DS,
// which the parent side of a cut answers, the names above the name asked.
func (w *walker) walk(ctx context.Context, st *lookupState, qname string, qtype uint16) (*walkResult, error) {
	cut := zoneCut{zone: ".", servers: w.roots}
	var cuts []zoneCut
	for delegations := 0; ; delegations++ {
		msg, child, from, err := w.queryZone(ctx, st, cut, qname, qtype)
		if err != nil {
			return nil, err
		}
		cut.servers = mergeServers([]nameServer{from}, cut.servers)
		cuts = append(cuts, cut)
		last := qname
		switch {
		case child != "":
			last = parentName(child)
		case qtype == dns.TypeDS:
			last = parentName(qname)
		}
		next, err := w.hiddenCut(ctx, st, cut, last)
		if err != nil {
			return nil, err
		}
		if next == nil && child != "" {
			next = &zoneCut{zone: child, servers: referralServers(msg, cut.zone, child)}
		}
		if next == nil {
			return &walkResult{
				qtype:  qtype,
				name:   qname,
				rcode:  msg.Rcode,
				answer: recordsAt(msg, qname, qtype),
				msg:    msg,
				cuts:   cuts,
			}, nil
		}
		if delegations == maxDelegations {
			return nil, &limitError{limit: limitDelegations}
		}
		cut = *next
	}
}

// parentName returns the name one label above name; the root's is the root.
func parentName(name string) string {
	i, end := dns.NextLabel(name, 0)
	if end || i >= len(name) {
		return "."
	}
	return name[i:]
}

// hiddenCut looks for a zone cut below cut.zone, at or above last, that the
// servers of cut answered or referred across. It asks those servers for the
// NS records of each name below cut.zone, from the highest down to last: a
// referral is a cut, and so is an authoritative answer holding the NS
// records of the name itself, the apex of a zone the same servers serve. The
// servers of such a zone are the server that answered for it, then those its
// NS records name, then the other servers of cut. Within cut, the server
// that answered one name is asked first for the next. A name error ends the
// search, as no name exists below it. It returns nil when there is no cut.
func (w *walker) hiddenCut(ctx context.Context, st *lookupState, cut zoneCut, last string) (*zoneCut, error) {
	labels := dns.SplitDomainName(last)
	for n := dns.CountLabel(cut.zone) + 1; n <= len(labels); n++ {
		name := dns.Fqdn(strings.Join(labels[len(labels)-n:], "."))
		msg, child, from, err := w.queryZone(ctx, st, cut, name, dns.TypeNS)
		if err != nil {
			return nil, err
		}
		cut.servers = mergeServers([]nameServer{from}, cut.servers)
		if child != "" {
			return &zoneCut{zone: child, servers: referralServers(msg, cut.zone, child)}, nil
		}
		if msg.Rcode == dns.RcodeNameError {
			return nil, nil
		}
		if apex := recordsAt(msg, name, dns.TypeNS); len(apex) > 0 {
			named := referralServers(&dns.Msg{Ns: apex, Extra: msg.Extra}, cut.zone, name)
			return &zoneCut{zone: name, servers: mergeServers([]nameServer{from}, named, cut.servers)}, nil
		}
	}
	return nil, nil
}

// mergeServers joins lists of servers in order, each name once, at its first
// place. A server's addresses are those of every entry of its name, in
// order, each once, so an address only a later list knows is kept.
func mergeServers(lists ...[]nameServer) []nameServer {
	var out []nameServer
	for _, s := range slices.Concat(lists...) {
		i := slices.IndexFunc(out, func(o nameServer) bool { return o.name == s.name })
		if i < 0 {
			i = len(out)
			out = append(out, nameServer{name: s.name})
		}
		for _, a := range s.addrs {
			if !slices.Contains(out[i].addrs, a) {
				out[i].addrs = append(out[i].addrs, a)
			}
		}
	}
	return out
}

// recordsAt returns the answer's records of qtype at name, class IN.
func recordsAt(msg *dns.Msg, name string, qtype uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range msg.Answer {
		h := rr.Header()
		if h.Rrtype == qtype && h.Class == dns.ClassINET && ownerIs(rr, name) {
			out = append(out, rr)
		}
	}
	return out
}

// isIN reports whether rr is of class IN, the only class a walk reads: a
// record of any other class in a referral, a redirection or an address is
// skipped.
func isIN(rr dns.RR) bool {
	return rr.Header().Class == dns.ClassINET
}

// ownerIs reports whether rr's owner name is name, ignoring case.
func ownerIs(rr dns.RR, name string) bool {
	return dns.CanonicalName(rr.Header().Name) == name
}

// queryZone asks the servers of cut, in turn, until one gives a usable
// response: an authoritative answer (child is empty) or a referral to child,
// a zone below cut. A server that does not answer, answers with a failure,
// or gives a response that is neither is skipped. from is the server that
// gave the response, the address that answered first in its addresses. When
// no server gives one the error says why the last one failed.
func (w *walker) queryZone(ctx context.Context, st *lookupState, cut zoneCut, qname string, qtype uint16) (msg *dns.Msg, child string, from nameServer, err error) {
	servers := cut.servers
	if len(servers) > maxServersPerZone {
		servers = servers[:maxServersPerZone]
	}
	var lastErr error
	// The servers with a known address are tried first, in the order of the
	// list; a server's own name is resolved only when those all failed. The
	// server that answered for a zone always has an address, so it stays
	// first.
	for _, glued := range []bool{true, false} {
		for _, ns := range servers {
			if glued != (len(ns.addrs) > 0) {
				continue
			}
			addrs := ns.addrs
			if !glued {
				var err error
				if addrs, err = w.serverAddrs(ctx, st, ns.name); err != nil {
					if stopsLookup(err) {
						return nil, "", nameServer{}, err
					}
					lastErr = fmt.Errorf("address of server %s: %w", ns.name, err)
					continue
				}
			}
			if len(addrs) > maxAddrsPerServer {
				addrs = addrs[:maxAddrsPerServer]
			}
			for _, addr := range addrs {
				msg, err := w.exchange(ctx, st, addr, qname, qtype)
				if err == nil {
					var child string
					if child, err = classify(msg, cut.zone, qname, qtype); err == nil {
						answered := []nameServer{{name: ns.name, addrs: []netip.Addr{addr}}, {name: ns.name, addrs: addrs}}
						return msg, child, mergeServers(answered)[0], nil
					}
				}
				if stopsLookup(err) {
					return nil, "", nameServer{}, err
				}
				lastErr = fmt.Errorf("server %s at %s: %w", ns.name, addr, err)
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no server address known")
	}
	return nil, "", nameServer{}, fmt.Errorf("no server of zone %s answered: %w", cut.zone, lastErr)
}

// classify reads one server's response for zone: an authoritative answer
// (child is empty), or a referral to child, a zone strictly below zone at or
// above qname (strictly above it when qtype is DS). Any other response is an
// error and the next server is tried.
func classify(msg *dns.Msg, zone, qname string, qtype uint16) (string, error) {
	if !msg.Response {
		return "", errors.New("the message is not a response")
	}
	if len(msg.Question) != 1 ||
		dns.CanonicalName(msg.Question[0].Name) != qname ||
		msg.Question[0].Qtype != qtype ||
		msg.Question[0].Qclass != dns.ClassINET {
		return "", errors.New("the response does not match the question")
	}
	switch msg.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
	default:
		return "", fmt.Errorf("the server answered %s", dns.RcodeToString[msg.Rcode])
	}
	if msg.Rcode == dns.RcodeSuccess && len(msg.Answer) == 0 {
		// The DS records of a zone are its parent's: a referral to the
		// zone asked for its own DS records leads to the side that has none.
		if child := referralZone(msg, zone, qname); child != "" && (qtype != dns.TypeDS || child != qname) {
			return child, nil
		}
	}
	if !msg.Authoritative {
		return "", errors.New("the response is neither authoritative nor a referral below the zone")
	}
	return "", nil
}

// referralZone returns the zone a referral delegates to: the owner of the
// first NS record in the authority section that is strictly below zone and
// at or above qname. It returns "" when there is none, so an upward or
// sideways referral is never followed.
func referralZone(msg *dns.Msg, zone, qname string) string {
	for _, rr := range msg.Ns {
		if _, ok := rr.(*dns.NS); !ok || !isIN(rr) {
			continue
		}
		owner := dns.CanonicalName(rr.Header().Name)
		if owner != zone && dns.IsSubDomain(zone, owner) && dns.IsSubDomain(owner, qname) {
			return owner
		}
	}
	return ""
}

// referralServers returns the servers a referral from zone names for child.
// An address in the additional section is taken only for a server whose name
// is at or under zone: the delegating zone may vouch for addresses in its
// own name space and no other, so any other server's name is resolved.
func referralServers(msg *dns.Msg, zone, child string) []nameServer {
	var servers []nameServer
	seen := map[string]bool{}
	for _, rr := range msg.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok || !isIN(rr) || !ownerIs(rr, child) {
			continue
		}
		name := dns.CanonicalName(ns.Ns)
		if seen[name] {
			continue
		}
		seen[name] = true
		s := nameServer{name: name}
		if dns.IsSubDomain(zone, name) {
			s.addrs = glueAddrs(msg, name)
		}
		servers = append(servers, s)
	}
	return servers
}

// glueAddrs returns the A and AAAA addresses the additional section gives
// for name.
func glueAddrs(msg *dns.Msg, name string) []netip.Addr {
	var addrs []netip.Addr
	for _, rr := range msg.Extra {
		if !isIN(rr) || !ownerIs(rr, name) {
			continue
		}
		switch a := rr.(type) {
		case *dns.A:
			if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
				addrs = append(addrs, ip)
			}
		case *dns.AAAA:
			if ip, ok := netip.AddrFromSlice(a.AAAA.To16()); ok {
				addrs = append(addrs, ip)
			}
		}
	}
	return addrs
}

// serverAddrs resolves a name server's own name to its IPv4 and IPv6
// addresses, from the root, nested at most maxServerDepth deep.
func (w *walker) serverAddrs(ctx context.Context, st *lookupState, name string) ([]netip.Addr, error) {
	if st.depth == maxServerDepth {
		return nil, &limitError{limit: limitServerDepth}
	}
	st.depth++
	defer func() { st.depth-- }()
	var addrs []netip.Addr
	var errs []error
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		res, err := w.resolve(ctx, st, name, qtype, nil)
		if err != nil {
			if stopsLookup(err) {
				return nil, err
			}
			errs = append(errs, err)
			continue
		}
		addrs = append(addrs, glueAddrs(&dns.Msg{Extra: res.answer}, res.name)...)
	}
	if len(addrs) == 0 {
		if len(errs) == 0 {
			return nil, fmt.Errorf("%s has no address", name)
		}
		return nil, errors.Join(errs...)
	}
	return addrs, nil
}

// exchange sends one iterative query to addr over UDP, and again over TCP
// when the UDP answer is truncated. It asks for DNSSEC records (the DO bit)
// and no recursion.
func (w *walker) exchange(ctx context.Context, st *lookupState, addr netip.Addr, qname string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(qname, qtype)
	m.RecursionDesired = false
	m.SetEdns0(udpSize, true)
	server := netip.AddrPortFrom(addr, w.port).String()

	r, err := w.send(ctx, st, "udp", m, server)
	if err != nil {
		return nil, fmt.Errorf("query over udp: %w", err)
	}
	if !r.Truncated {
		return r, nil
	}
	if r, err = w.send(ctx, st, "tcp", m, server); err != nil {
		return nil, fmt.Errorf("query over tcp after a truncated answer: %w", err)
	}
	if r.Truncated {
		return nil, errors.New("the answer over tcp is truncated")
	}
	return r, nil
}

// send counts and sends one query over network ("udp" or "tcp").
func (w *walker) send(ctx context.Context, st *lookupState, network string, m *dns.Msg, server string) (*dns.Msg, error) {
	if st.queries == maxQueries {
		return nil, &limitError{limit: limitQueries}
	}
	st.queries++
	qctx, cancel := context.WithTimeout(ctx, w.queryTimeout)
	defer cancel()
	c := &dns.Client{Net: network, UDPSize: udpSize, Timeout: w.queryTimeout}
	r, _, err := c.ExchangeContext(qctx, m, server)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", errLookupDone, context.Cause(ctx))
		}
		return nil, err
	}
	return r, nil
}
