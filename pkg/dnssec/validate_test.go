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
	"encoding/asn1"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// wantStatus looks name up and asserts the status, an answer exactly when
// the zone has one, and an error exactly for bogus and indeterminate.
func wantStatus(t *testing.T, v *validator, name string, qtype uint16, want status) *result {
	t.Helper()
	res, err := v.lookup(context.Background(), name, qtype)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if res.status != want {
		t.Fatalf("%s %s: %s (%v), want %s", name, dns.TypeToString[qtype], res.status, res.err, want)
	}
	failed := want == statusBogus || want == statusIndeterminate
	if (res.err != nil) != failed {
		t.Fatalf("%s: status %s with error %v", name, res.status, res.err)
	}
	if want != statusSecure && want != statusInsecure && len(res.answer) != 0 {
		t.Fatalf("%s: status %s with records %v", name, res.status, res.answer)
	}
	if want == statusSecure && len(res.answer) == 0 {
		t.Fatalf("%s: secure with no record", name)
	}
	return res
}

// The five results but indeterminate, in every checked algorithm.
func TestValidatorEveryCheckedAlgorithm(t *testing.T) {
	for i := range sigAlgorithms {
		t.Run(sigAlgorithms[i].name, func(t *testing.T) {
			t.Parallel()
			v := newSignedTree(t, &sigAlgorithms[i]).validator()
			for _, tc := range []struct {
				name  string
				qtype uint16
				want  status
			}{
				{"www.signed.", dns.TypeA, statusSecure},
				{"www.hashed.", dns.TypeA, statusSecure},
				{"www.sub.signed.", dns.TypeA, statusSecure},
				{"www.unsigned.", dns.TypeA, statusInsecure},
				{"missing.unsigned.", dns.TypeA, statusInsecure},
				{"www.bogus.", dns.TypeA, statusBogus},
				{"missing.signed.", dns.TypeA, statusSecureDenial},
				{"missing.hashed.", dns.TypeA, statusSecureDenial},
				{"www.signed.", dns.TypeAAAA, statusSecureDenial},
				{"www.hashed.", dns.TypeAAAA, statusSecureDenial},
			} {
				wantStatus(t, v, tc.name, tc.qtype, tc.want)
			}
		})
	}
}

// Each shape of answer and of denial, with NSEC, with NSEC3, and with NSEC3
// that opts out, where a name that is not there may be an unsigned
// delegation, so its denial is insecure.
func TestValidatorAnswerShapes(t *testing.T) {
	v := newSignedTree(t, algByName(t, "Ed25519")).validator()
	for _, tc := range []struct {
		name                   string
		qtype                  uint16
		nsec, nsec3, nsec3Opts status
	}{
		{"www.", dns.TypeA, statusSecure, statusSecure, statusSecure},
		{"alias.", dns.TypeA, statusSecure, statusSecure, statusSecure},
		{"www.moved.", dns.TypeA, statusSecure, statusSecure, statusSecure},
		{"alias.", dns.TypeCNAME, statusSecure, statusSecure, statusSecure},
		{"www.moved.", dns.TypeCNAME, statusSecure, statusSecure, statusSecure},
		{"moved.", dns.TypeDNAME, statusSecure, statusSecure, statusSecure},
		{"x.wild.", dns.TypeA, statusSecure, statusSecure, statusInsecure},
		{"y.x.wild.", dns.TypeA, statusSecure, statusSecure, statusInsecure},
		{"x.wild.", dns.TypeAAAA, statusSecureDenial, statusSecureDenial, statusInsecure},
		{"ent.", dns.TypeA, statusSecureDenial, statusSecureDenial, statusSecureDenial},
		{"gap.", dns.TypeA, statusSecureDenial, statusSecureDenial, statusInsecure},
		{"gap.", dns.TypeTXT, statusSecureDenial, statusSecureDenial, statusInsecure},
		{"gap.", dns.TypeCAA, statusSecureDenial, statusSecureDenial, statusInsecure},
		{"missing.", dns.TypeA, statusSecureDenial, statusSecureDenial, statusInsecure},
		{"a.b.missing.", dns.TypeA, statusSecureDenial, statusSecureDenial, statusInsecure},
		{"missing.sub.", dns.TypeA, statusSecureDenial, statusSecureDenial, statusSecureDenial},
		{"sub.", dns.TypeDS, statusSecure, statusSecure, statusSecure},
		{"plain.", dns.TypeDS, statusSecureDenial, statusSecureDenial, statusInsecure},
		{"www.plain.", dns.TypeA, statusInsecure, statusInsecure, statusInsecure},
		{"", dns.TypeDNSKEY, statusSecure, statusSecure, statusSecure},
	} {
		wantStatus(t, v, tc.name+"signed.", tc.qtype, tc.nsec)
		wantStatus(t, v, tc.name+"hashed.", tc.qtype, tc.nsec3)
		wantStatus(t, v, tc.name+"optout.", tc.qtype, tc.nsec3Opts)
	}
	if res := wantStatus(t, v, "alias.signed.", dns.TypeA, statusSecure); res.name != "www.signed." {
		t.Fatalf("the name that answered is %s, want www.signed.", res.name)
	}
}

// An answer reached through redirections is as weak as its weakest zone.
func TestValidatorRedirectionTakesTheWeakestZone(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	links := testRRs(t,
		"plain.links.signed. 3600 IN CNAME www.unsigned.",
		"bogus.links.signed. 3600 IN CNAME www.bogus.",
		"missing.links.signed. 3600 IN CNAME missing.hashed.",
		"far.links.signed. 3600 IN CNAME alias.hashed.")
	back := testRRs(t, "back.unsigned. 3600 IN CNAME www.signed.")
	tr.change(func() {
		tr.zones["signed."].rrs = append(tr.zones["signed."].rrs, links...)
		tr.zones["unsigned."].rrs = append(tr.zones["unsigned."].rrs, back...)
	})
	v := tr.validator()
	wantStatus(t, v, "plain.links.signed.", dns.TypeA, statusInsecure)
	wantStatus(t, v, "back.unsigned.", dns.TypeA, statusInsecure)
	wantStatus(t, v, "bogus.links.signed.", dns.TypeA, statusBogus)
	wantStatus(t, v, "missing.links.signed.", dns.TypeA, statusSecureDenial)
	wantStatus(t, v, "far.links.signed.", dns.TypeA, statusSecure)
	wantStatus(t, v, "plain.links.signed.", dns.TypeCNAME, statusSecure)
}

// Under a strict FIPS build nothing NSEC3 proves can be checked: the lookup
// is indeterminate, never a denial and never insecure. NSEC proofs and
// signed answers are not touched.
func TestValidatorStrictFIPS(t *testing.T) {
	old := strictFIPS
	t.Cleanup(func() { strictFIPS = old })
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	key := newTestKey(t, "ed448.", algByName(t, "Ed448"))
	addZone(t, tr, "ed448.", dns.SHA256, key)
	v := tr.validator()
	wantStatus(t, v, "www.ed448.", dns.TypeA, statusSecure)

	// The servers of this test hash with SHA-1 themselves, so the build is
	// not strict; only the resolver's own check of it is.
	strictFIPS = func() bool { return true }
	for _, name := range []string{"missing.hashed.", "www.plain.hashed.", "x.wild.hashed.", "missing.optout."} {
		if res := wantStatus(t, v, name, dns.TypeA, statusIndeterminate); !errors.Is(res.err, errNSEC3Strict) ||
			!errors.Is(res.err, errIndeterminate) {
			t.Fatalf("%s: %v, want the strict build named", name, res.err)
		}
	}
	wantStatus(t, v, "www.hashed.", dns.TypeAAAA, statusIndeterminate)
	wantStatus(t, v, "www.hashed.", dns.TypeA, statusSecure)
	wantStatus(t, v, "missing.signed.", dns.TypeA, statusSecureDenial)
	wantStatus(t, v, "www.plain.signed.", dns.TypeA, statusInsecure)
	wantStatus(t, v, "www.ed448.", dns.TypeA, statusInsecure)
}

// addZone replaces zone bogus. of tr by origin, signed by keys and delegated
// with DS records of digest type digest.
func addZone(t *testing.T, tr *signedTree, origin string, digest uint8, keys ...*testKey) *signedZone {
	t.Helper()
	ns := testRRs(t, origin+" 3600 IN NS ns.unsigned.")
	z := newSignedZone(t, origin, keys, "www."+origin+" 3600 IN A 192.0.2.1", origin+" 3600 IN NS ns.unsigned.")
	tr.change(func() {
		tr.root.rrs = append(tr.root.rrs, ns...)
		tr.root.delegate(origin, digest, keys...)
		*tr.zones["bogus."] = *z
	})
	return tr.zones["bogus."]
}

// A zone signed only with a number, an object identifier or a DS digest the
// resolver does not take reads insecure; one more key it checks decides.
func TestValidatorUncheckedAlgorithms(t *testing.T) {
	ed := algByName(t, "Ed25519")
	other := *ed
	other.number, other.oid = algPrivateOID, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	algs := []sigAlgorithm{other}
	for _, n := range []uint8{1, 3, 5, 6, 7, 12, 17, 23} {
		a := *ed
		a.number = n
		algs = append(algs, a)
	}
	tr := newSignedTree(t, ed)
	for i := range algs {
		root := newSignedZone(t, ".", []*testKey{tr.rootKey}, "ns.unsigned. 3600 IN A 127.0.0.3")
		tr.change(func() { *tr.root = *root })
		key := newTestKey(t, "odd.", &algs[i])
		z := addZone(t, tr, "odd.", dns.SHA256, key)
		wantStatus(t, tr.validator(), "www.odd.", dns.TypeA, statusInsecure)
		wantStatus(t, tr.validator(), "missing.odd.", dns.TypeA, statusInsecure)

		good := newTestKey(t, "odd.", ed)
		tr.change(func() {
			tr.root.delegate("odd.", dns.SHA384, good)
			z.keys, z.rrs = append(z.keys, good), append(z.rrs, good.dnskey)
		})
		wantStatus(t, tr.validator(), "www.odd.", dns.TypeA, statusSecure)
	}
	addZone(t, tr, "sha1.", dns.SHA1, newTestKey(t, "sha1.", ed))
	wantStatus(t, tr.validator(), "www.sha1.", dns.TypeA, statusInsecure)
}

// dropType removes the records of type t and their signatures.
func dropType(rrs []dns.RR, t uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if sig, ok := rr.(*dns.RRSIG); rr.Header().Rrtype != t && (!ok || sig.TypeCovered != t) {
			out = append(out, rr)
		}
	}
	return out
}

// What an attacker, or a broken server, changes on the way is bogus.
func TestValidatorBogus(t *testing.T) {
	ed := algByName(t, "Ed25519")
	nameError := func(_ dns.Question, m *dns.Msg) { m.Answer, m.Rcode = nil, dns.RcodeNameError }
	for _, tc := range []struct {
		what, why, zone, name string
		qtype                 uint16
		change                func(t *testing.T, tr *signedTree, z *signedZone)
	}{
		{"signatures stripped", "www.signed. A in zone signed.: no signature by a key", "signed.", "www.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					m.Answer = dropType(m.Answer, dns.TypeRRSIG)
				}
			}
		}},
		{"signatures expired", "the signature is not valid at", "signed.", "www.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.at = z.at.Add(-48 * time.Hour)
		}},
		{"keys missing", "no key of zone signed. is one its parent", "signed.", "www.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(_ dns.Question, m *dns.Msg) { m.Answer = dropType(m.Answer, dns.TypeDNSKEY) }
		}},
		{"a key the parent does not name", "no key of zone signed. is one its parent", "signed.", "www.signed.", dns.TypeA, func(t *testing.T, _ *signedTree, z *signedZone) {
			k := newTestKey(t, "signed.", ed)
			z.rrs = append(dropType(z.rrs, dns.TypeDNSKEY), k.dnskey)
			z.keys = []*testKey{k}
		}},
		{"a key added beside the parent's", "signed. DNSKEY in zone signed.: no signature by a key", "signed.", "www.signed.", dns.TypeA, func(t *testing.T, _ *signedTree, z *signedZone) {
			k := newTestKey(t, "signed.", ed)
			z.rrs = append(z.rrs, k.dnskey)
			z.keys = []*testKey{k}
		}},
		{"the DS records removed", "does not prove that signed. is an unsigned delegation", ".", "www.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(_ dns.Question, m *dns.Msg) { m.Answer = dropType(m.Answer, dns.TypeDS) }
		}},
		{"the DS records of a wildcard", "the DS records of signed. are expanded from a wildcard", ".", "www.signed.", dns.TypeA, func(_ *testing.T, tr *signedTree, z *signedZone) {
			z.delegate("*.", dns.SHA256, tr.zones["signed."].keys...)
			z.edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeDS && q.Name == "signed." {
					m.Answer = z.signed(z.find("*.", dns.TypeDS), "signed.")
				}
			}
		}},
		{"an unsigned delegation without its proof", "does not prove that unsigned. is an unsigned delegation", ".", "www.unsigned.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(_ dns.Question, m *dns.Msg) { m.Ns = nil }
		}},
		{"a denial without its proof", "does not prove that missing.signed. does not exist", "signed.", "missing.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(_ dns.Question, m *dns.Msg) { m.Ns = nil }
		}},
		{"a name that exists denied, NSEC", "no NSEC record covers www.signed.", "signed.", "www.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					nameError(q, m)
					m.Ns = append(z.denialAt("www.signed."), z.denialAt("missing.signed.")...)
				}
			}
		}},
		{"a name that exists denied, NSEC3", "no NSEC3 record covers www.hashed.", "hashed.", "www.hashed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					nameError(q, m)
					m.Ns = z.denials("missing.hashed.")
				}
			}
		}},
		{"a type that exists denied", "www.hashed. has A records", "hashed.", "www.hashed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					m.Answer, m.Ns = nil, z.denialAt("www.hashed.")
				}
			}
		}},
		{"a wildcard's record moved to a name that exists", "no NSEC record covers www.signed.", "signed.", "www.signed.", dns.TypeA, func(t *testing.T, _ *signedTree, z *signedZone) {
			z.rrs = append(z.rrs, testRRs(t, "*.signed. 3600 IN A 192.0.2.66")...)
			z.edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					m.Answer = z.signed(z.find("*.signed.", dns.TypeA), "www.signed.")
					m.Ns = z.denialAt("www.signed.")
				}
			}
		}},
		{"a wildcard's record without its proof", "no name is closer to x.wild.hashed.", "hashed.", "x.wild.hashed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeA {
					m.Ns = nil
				}
			}
		}},
		{"the target of a DNAME changed", "not the one the DNAME record at moved.signed. gives", "signed.", "www.moved.signed.", dns.TypeA, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(_ dns.Question, m *dns.Msg) {
				for _, rr := range m.Answer {
					if c, ok := rr.(*dns.CNAME); ok {
						c.Target = "www.unsigned."
					}
				}
			}
		}},
		{"the target of a DNAME changed, CNAME asked", "not the one the DNAME record at moved.signed. gives", "signed.", "www.moved.signed.", dns.TypeCNAME, func(_ *testing.T, _ *signedTree, z *signedZone) {
			z.edit = func(_ dns.Question, m *dns.Msg) {
				for _, rr := range m.Answer {
					if c, ok := rr.(*dns.CNAME); ok {
						c.Target = "www.unsigned."
					}
				}
			}
		}},
		{"a CNAME added beside the one a DNAME gives", "not the one the DNAME record at moved.signed. gives", "signed.", "www.moved.signed.", dns.TypeCNAME, func(t *testing.T, _ *signedTree, z *signedZone) {
			added := testRRs(t, "www.moved.signed. 3600 IN CNAME www.unsigned.")
			z.edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeCNAME {
					m.Answer = append(m.Answer, added...)
				}
			}
		}},
		{"a delegation made up at a signed name", "the name is not a delegation", "signed.", "www.signed.", dns.TypeA, func(t *testing.T, _ *signedTree, z *signedZone) {
			ns := testRRs(t, "www.signed. 3600 IN NS ns.unsigned.")
			z.edit = func(q dns.Question, m *dns.Msg) {
				if q.Qtype == dns.TypeNS && q.Name == "www.signed." {
					m.Answer, m.Ns = ns, nil
				}
			}
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			tr := newSignedTree(t, ed)
			z := tr.root
			if tc.zone != "." {
				z = tr.zones[tc.zone]
			}
			tr.change(func() { tc.change(t, tr, z) })
			if res := wantStatus(t, tr.validator(), tc.name, tc.qtype, statusBogus); !errors.Is(res.err, errBogus) {
				t.Fatalf("error %v is not bogus", res.err)
			} else if !strings.Contains(res.err.Error(), tc.why) {
				t.Fatalf("error %v, want %q", res.err, tc.why)
			}
		})
	}
}

// The trusted key decides: another key for the root is bogus, a key of an
// algorithm the resolver does not check is insecure, and with no key at all
// nothing can be said.
func TestValidatorTrustedKey(t *testing.T) {
	ed := algByName(t, "Ed25519")
	tr := newSignedTree(t, ed)
	v := tr.validator()
	v.anchors = []*dns.DNSKEY{newTestKey(t, ".", ed).dnskey}
	wantStatus(t, v, "www.signed.", dns.TypeA, statusBogus)
	forbidden := *ed
	forbidden.number = dns.RSASHA1
	v.anchors = []*dns.DNSKEY{newTestKey(t, ".", &forbidden).dnskey}
	wantStatus(t, v, "www.signed.", dns.TypeA, statusInsecure)
	v.anchors = nil
	wantStatus(t, v, "www.signed.", dns.TypeA, statusIndeterminate)
}

// A server that fails or never answers gives indeterminate, for the answer
// and for the keys, never a denial.
func TestValidatorServerFailureIsIndeterminate(t *testing.T) {
	tr := newSignedTree(t, algByName(t, "Ed25519"))
	fail := func(q dns.Question, m *dns.Msg) {
		if q.Qtype == dns.TypeDNSKEY {
			m.Rcode = dns.RcodeServerFailure
		}
	}
	tr.change(func() { tr.zones["signed."].edit = fail })
	wantStatus(t, tr.validator(), "www.signed.", dns.TypeA, statusIndeterminate)
	tr.change(func() {
		tr.zones["signed."].edit = func(_ dns.Question, m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }
	})
	wantStatus(t, tr.validator(), "missing.signed.", dns.TypeA, statusIndeterminate)

	n := newTestNet(t, "127.0.0.2")
	v := tr.validator()
	v.walker = n.walker("127.0.0.2")
	wantStatus(t, v, "www.signed.", dns.TypeA, statusIndeterminate)
}

// A question with no record set to validate is refused.
func TestValidatorRefusesQuestion(t *testing.T) {
	v := newValidator(nil, nil)
	for _, q := range []struct {
		name  string
		qtype uint16
	}{{"", dns.TypeA}, {"a..b.", dns.TypeA}, {"a.", dns.TypeANY}, {"a.", dns.TypeRRSIG}, {"a.", dns.TypeOPT}, {"a.", dns.TypeAXFR}} {
		if res, err := v.lookup(context.Background(), q.name, q.qtype); err == nil || res != nil {
			t.Fatalf("%q type %d: got %v, want an error", q.name, q.qtype, res)
		}
	}
}

func TestStatusString(t *testing.T) {
	for s, want := range []string{"indeterminate", "secure", "secure denial", "insecure", "bogus"} {
		if got := status(s).String(); got != want {
			t.Fatalf("status %d reads %q, want %q", s, got, want)
		}
	}
}
