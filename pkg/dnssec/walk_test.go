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
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// walkTree is an unsigned test zone tree on loopback:
//
//	.            127.0.0.2   the test root
//	example.     127.0.0.3   delegates sub., trunc., far.
//	sub.example. 127.0.0.4   www, alias (CNAME www)
//	other.       127.0.0.5   ns.other. at 127.0.0.11
//	silent.      127.0.0.6   bound, never answers
//	failing.     127.0.0.7   answers SERVFAIL
//	lame.        127.0.0.8   (lame: an upward referral) then 127.0.0.9
//	trunc.example. 127.0.0.10 truncates every UDP answer
//	far.example. 127.0.0.11  its server's name is out of example.'s bailiwick
type walkTree struct {
	net   *testNet
	trunc *counted
}

func newWalkTree(t *testing.T) *walkTree {
	t.Helper()
	n := newTestNet(t, "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6",
		"127.0.0.7", "127.0.0.8", "127.0.0.9", "127.0.0.10", "127.0.0.11")
	n.serve("127.0.0.2", newTestZone(t, ".",
		"example. 3600 IN NS ns.example.",
		"ns.example. 3600 IN A 127.0.0.3",
		"other. 3600 IN NS ns.other.",
		"ns.other. 3600 IN A 127.0.0.5",
		"silent. 3600 IN NS ns.silent.",
		"ns.silent. 3600 IN A 127.0.0.6",
		"failing. 3600 IN NS ns.failing.",
		"ns.failing. 3600 IN A 127.0.0.7",
		"lame. 3600 IN NS ns1.lame.",
		"lame. 3600 IN NS ns2.lame.",
		"ns1.lame. 3600 IN A 127.0.0.8",
		"ns2.lame. 3600 IN A 127.0.0.9",
		"onlylame. 3600 IN NS ns.onlylame.",
		"ns.onlylame. 3600 IN A 127.0.0.8",
		"a-cycle. 3600 IN NS ns.b-cycle.",
		"b-cycle. 3600 IN NS ns.a-cycle.",
	))
	n.serve("127.0.0.3", newTestZone(t, "example.",
		"example. 3600 IN NS ns.example.",
		"ns.example. 3600 IN A 127.0.0.3",
		"sub.example. 3600 IN NS ns.sub.example.",
		"ns.sub.example. 3600 IN A 127.0.0.4",
		"trunc.example. 3600 IN NS ns.trunc.example.",
		"ns.trunc.example. 3600 IN A 127.0.0.10",
		// The glue for ns.other. is outside example.'s name space and
		// points at the silent server: a walker that took it would fail.
		"far.example. 3600 IN NS ns.other.",
		"ns.other. 3600 IN A 127.0.0.6",
		"loop.example. 3600 IN CNAME loop2.example.",
		"loop2.example. 3600 IN CNAME loop.example.",
	))
	n.serve("127.0.0.4", newTestZone(t, "sub.example.",
		"sub.example. 3600 IN NS ns.sub.example.",
		"ns.sub.example. 3600 IN A 127.0.0.4",
		"www.sub.example. 3600 IN A 192.0.2.1",
		"alias.sub.example. 3600 IN CNAME www.sub.example.",
	))
	n.serve("127.0.0.5", newTestZone(t, "other.",
		"other. 3600 IN NS ns.other.",
		"ns.other. 3600 IN A 127.0.0.11",
	))
	n.serve("127.0.0.7", rcodeOnly(dns.RcodeServerFailure))
	n.serve("127.0.0.8", upwardReferral{})
	n.serve("127.0.0.9", newTestZone(t, "lame.",
		"lame. 3600 IN NS ns2.lame.",
		"www.lame. 3600 IN A 192.0.2.9",
	))
	tree := &walkTree{net: n}
	tree.trunc = &counted{h: newTestZone(t, "trunc.example.",
		"trunc.example. 3600 IN NS ns.trunc.example.",
		"big.trunc.example. 3600 IN A 192.0.2.10",
	)}
	n.serve("127.0.0.10", truncating{h: tree.trunc})
	n.serve("127.0.0.11", newTestZone(t, "far.example.",
		"far.example. 3600 IN NS ns.other.",
		"www.far.example. 3600 IN A 192.0.2.11",
	))
	return tree
}

// upwardReferral answers every query with a non-authoritative referral to
// the root: a lame server.
type upwardReferral struct{}

func (upwardReferral) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	ns, _ := dns.NewRR(". 3600 IN NS a.root.test.")
	m.Ns = []dns.RR{ns}
	_ = w.WriteMsg(m)
}

func (tr *walkTree) lookup(t *testing.T, name string, qtype uint16) (*walkResult, error) {
	t.Helper()
	return tr.net.walker("127.0.0.2").lookup(context.Background(), name, qtype)
}

// wantAddress asserts res answered with exactly one A record of addr.
func wantAddress(t *testing.T, res *walkResult, addr string) {
	t.Helper()
	if res.rcode != dns.RcodeSuccess || len(res.answer) != 1 {
		t.Fatalf("rcode %s, answer %v: want one A record", dns.RcodeToString[res.rcode], res.answer)
	}
	if got := res.answer[0].(*dns.A).A.String(); got != addr {
		t.Fatalf("answer %s, want %s", got, addr)
	}
}

// wantIndeterminate asserts err is indeterminate and no answer came.
func wantIndeterminate(t *testing.T, res *walkResult, err error) {
	t.Helper()
	if res != nil {
		t.Fatalf("got an answer %v, want indeterminate", res.answer)
	}
	if !errors.Is(err, errIndeterminate) {
		t.Fatalf("error %v, want indeterminate", err)
	}
}

func TestWalkFollowsTwoDelegations(t *testing.T) {
	tree := newWalkTree(t)
	res, err := tree.lookup(t, "WWW.Sub.Example.", dns.TypeA)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	wantAddress(t, res, "192.0.2.1")
	var zones []string
	for _, c := range res.cuts {
		zones = append(zones, c.zone)
	}
	if got := strings.Join(zones, " "); got != ". example. sub.example." {
		t.Fatalf("zones walked %q, want \". example. sub.example.\"", got)
	}
	if res.name != "www.sub.example." || res.qname != "www.sub.example." {
		t.Fatalf("name %q qname %q", res.name, res.qname)
	}
}

func TestWalkNameErrorAndNoData(t *testing.T) {
	tree := newWalkTree(t)
	res, err := tree.lookup(t, "missing.sub.example.", dns.TypeA)
	if err != nil {
		t.Fatalf("lookup of a missing name: %v", err)
	}
	if res.rcode != dns.RcodeNameError || len(res.answer) != 0 {
		t.Fatalf("missing name: rcode %s answer %v, want NXDOMAIN and none",
			dns.RcodeToString[res.rcode], res.answer)
	}
	res, err = tree.lookup(t, "www.sub.example.", dns.TypeAAAA)
	if err != nil {
		t.Fatalf("lookup of a missing type: %v", err)
	}
	if res.rcode != dns.RcodeSuccess || len(res.answer) != 0 {
		t.Fatalf("missing type: rcode %s answer %v, want NOERROR and none",
			dns.RcodeToString[res.rcode], res.answer)
	}
}

func TestWalkFetchesTruncatedAnswerOverTCP(t *testing.T) {
	tree := newWalkTree(t)
	res, err := tree.lookup(t, "big.trunc.example.", dns.TypeA)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	wantAddress(t, res, "192.0.2.10")
	if tree.trunc.tcp.Load() == 0 {
		t.Fatal("the truncated answer was not fetched over TCP")
	}
}

func TestWalkServerNotAnsweringIsIndeterminate(t *testing.T) {
	tree := newWalkTree(t)
	res, err := tree.lookup(t, "www.silent.", dns.TypeA)
	wantIndeterminate(t, res, err)
	if !strings.Contains(err.Error(), "no server of zone silent. answered") {
		t.Fatalf("error %v does not name the zone", err)
	}
}

func TestWalkServerFailureIsIndeterminate(t *testing.T) {
	tree := newWalkTree(t)
	res, err := tree.lookup(t, "www.failing.", dns.TypeA)
	wantIndeterminate(t, res, err)
	if !strings.Contains(err.Error(), "SERVFAIL") {
		t.Fatalf("error %v does not name the server failure", err)
	}
}

func TestWalkSkipsLameServer(t *testing.T) {
	tree := newWalkTree(t)
	res, err := tree.lookup(t, "www.lame.", dns.TypeA)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	wantAddress(t, res, "192.0.2.9")

	res, err = tree.lookup(t, "www.onlylame.", dns.TypeA)
	wantIndeterminate(t, res, err)
}

func TestWalkIgnoresGlueOutsideBailiwick(t *testing.T) {
	tree := newWalkTree(t)
	res, err := tree.lookup(t, "www.far.example.", dns.TypeA)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	wantAddress(t, res, "192.0.2.11")
}

func TestWalkFollowsCNAME(t *testing.T) {
	tree := newWalkTree(t)
	res, err := tree.lookup(t, "alias.sub.example.", dns.TypeA)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	wantAddress(t, res, "192.0.2.1")
	if res.qname != "alias.sub.example." || res.name != "www.sub.example." || len(res.redirections) != 1 {
		t.Fatalf("qname %q name %q redirections %v", res.qname, res.name, res.redirections)
	}
}

func TestWalkCNAMELoopStopsAtLimit(t *testing.T) {
	tree := newWalkTree(t)
	res, err := tree.lookup(t, "loop.example.", dns.TypeA)
	wantIndeterminate(t, res, err)
	var le *limitError
	if !errors.As(err, &le) || le.limit != limitRedirections {
		t.Fatalf("error %v, want the %s limit", err, limitRedirections)
	}
}

func TestWalkServerNameCycleStopsAtLimit(t *testing.T) {
	tree := newWalkTree(t)
	res, err := tree.lookup(t, "www.a-cycle.", dns.TypeA)
	wantIndeterminate(t, res, err)
	var le *limitError
	if !errors.As(err, &le) || le.limit != limitServerDepth {
		t.Fatalf("error %v, want the %s limit", err, limitServerDepth)
	}
}

func TestWalkRefusesBadName(t *testing.T) {
	w := newWalker(nil)
	for _, name := range []string{"", "a..b."} {
		if res, err := w.lookup(context.Background(), name, dns.TypeA); err == nil || res != nil {
			t.Fatalf("name %q: got %v, %v; want an error", name, res, err)
		}
	}
}
