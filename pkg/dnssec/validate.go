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
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// status is the typed result of a validated lookup. The zero value is
// indeterminate, so a result never filled in reads as no answer.
type status int

// The five results (docs/plans/3595.md, "Design decisions").
const (
	// statusIndeterminate: the lookup ended without an answer that could
	// be checked, by a timeout, a server failure or a limit.
	statusIndeterminate status = iota
	// statusSecure: the records are validated from the trusted key.
	statusSecure
	// statusSecureDenial: the zone proves the name, or the type at the
	// name, does not exist.
	statusSecureDenial
	// statusInsecure: a zone above the answer proves that what is below it
	// is unsigned, or signed only with algorithms the resolver does not
	// check.
	statusInsecure
	// statusBogus: validation failed.
	statusBogus
)

func (s status) String() string {
	switch s {
	case statusSecure:
		return "secure"
	case statusSecureDenial:
		return "secure denial"
	case statusInsecure:
		return "insecure"
	case statusBogus:
		return "bogus"
	}
	return "indeterminate"
}

// result is what one validated lookup found.
type result struct {
	status status
	// name is the name that answered: the name asked, or the target of the
	// last CNAME followed.
	name string
	// answer holds the records asked for, when the status is secure or
	// insecure and the name has them. It is empty for every other status:
	// data that did not validate is never handed out.
	answer []dns.RR
	// err says why the status is bogus or indeterminate; nil otherwise.
	err error
}

// validator is the validating resolver: the walk, and the check of every
// signature from a trusted key down to the answer.
type validator struct {
	walker *walker
	// anchors are the trusted keys of the zone the walk starts at.
	anchors []*dns.DNSKEY
	// now is the time signatures are checked at.
	now func() time.Time
}

// newValidator returns a validator that starts at roots, the servers of the
// zone whose trusted keys are anchors.
func newValidator(roots []nameServer, anchors []*dns.DNSKEY) *validator {
	return &validator{walker: newWalker(roots), anchors: anchors, now: time.Now}
}

// validation is one lookup being validated: the work it has spent and what
// it has learned of each zone. Both live for that lookup only.
type validation struct {
	*validator
	st    lookupState
	at    time.Time
	zones map[string]zoneTrust
	// insecure is true once a link of the lookup was found insecure.
	insecure bool
}

// zoneTrust is what the chain says of a zone: its validated keys, or none
// when the zone is insecure.
type zoneTrust struct {
	keys []*dns.DNSKEY
}

func (z zoneTrust) secure() bool { return len(z.keys) > 0 }

// lookup resolves qname and qtype and validates the answer. The error is
// only for a question that cannot be asked; every other outcome is in the
// result.
func (v *validator) lookup(ctx context.Context, qname string, qtype uint16) (*result, error) {
	if _, ok := dns.IsDomainName(qname); !ok || qname == "" {
		return nil, fmt.Errorf("dnssec: %q is not a domain name", qname)
	}
	if !dataType(qtype) {
		return nil, fmt.Errorf("dnssec: type %d has no record set that can be validated", qtype)
	}
	qname = dns.CanonicalName(qname)
	ctx, cancel := context.WithTimeoutCause(ctx, v.walker.lookupTime, &limitError{limit: limitTime})
	defer cancel()

	s := &validation{validator: v, at: v.now(), zones: map[string]zoneTrust{}}
	res, err := v.walker.resolve(ctx, &s.st, qname, qtype, func(res *walkResult, cname *dns.CNAME) error {
		return s.link(ctx, res, cname)
	})
	question := qname + " " + dns.TypeToString[qtype]
	switch {
	case errors.Is(err, errBogus):
		return &result{status: statusBogus, name: qname, err: fmt.Errorf("lookup of %s: %w", question, err)}, nil
	case err != nil:
		return &result{name: qname, err: &indeterminateError{reason: "lookup of " + question, err: err}}, nil
	}
	out := &result{name: res.name, answer: res.answer}
	switch {
	case s.insecure:
		out.status = statusInsecure
	case len(res.answer) > 0:
		out.status = statusSecure
	default:
		out.status = statusSecureDenial
	}
	return out, nil
}

// dataType reports whether t is a type of data records a zone signs: not
// RRSIG, nor a type that stands only in a question or a message.
func dataType(t uint16) bool {
	return t != dns.TypeNone && t != dns.TypeOPT && t != dns.TypeRRSIG && (t < 128 || t > 255)
}

// link validates one walk of a lookup: the chain of trust to the zone that
// answered, then its answer, which is a CNAME record to follow when cname is
// not nil. It marks the lookup insecure when the zone or the answer is.
func (s *validation) link(ctx context.Context, res *walkResult, cname *dns.CNAME) error {
	trust, err := s.chain(ctx, res.cuts)
	if err != nil {
		return err
	}
	if !trust.secure() {
		s.insecure = true
		return nil
	}
	zone := res.cuts[len(res.cuts)-1].zone
	var optOut bool
	switch {
	case cname != nil:
		optOut, err = s.redirection(res.msg, zone, trust.keys, cname)
	case len(res.answer) > 0 && res.qtype == dns.TypeCNAME:
		// Any of them may be made from a DNAME record, so each is checked.
		for _, rr := range res.answer {
			if c, ok := rr.(*dns.CNAME); ok && err == nil {
				optOut, err = s.redirection(res.msg, zone, trust.keys, c)
			}
		}
	case len(res.answer) > 0:
		optOut, err = s.positive(res.msg, zone, trust.keys, res.answer)
	case res.rcode == dns.RcodeNameError:
		optOut, err = newDenial(res.msg, zone, trust.keys, s.at).nameError(res.name)
	default:
		optOut, err = newDenial(res.msg, zone, trust.keys, s.at).noData(res.name, res.qtype)
	}
	if optOut {
		s.insecure = true
	}
	return err
}

// positive validates a record set of an answer. One expanded from a wildcard
// needs the proof that no closer name exists.
func (s *validation) positive(msg *dns.Msg, zone string, keys []*dns.DNSKEY, rrset []dns.RR) (optOut bool, err error) {
	sig, err := verifySet(rrset, msg.Answer, keys, zone, s.at)
	if err != nil {
		return false, err
	}
	owner := dns.CanonicalName(rrset[0].Header().Name)
	if int(sig.Labels) == ownerLabels(owner) {
		return false, nil
	}
	return newDenial(msg, zone, keys, s.at).noCloser(owner, lastLabels(owner, int(sig.Labels)))
}

// redirection validates a CNAME record. One a server made from a DNAME
// record carries no signature: the DNAME record is validated and the target
// it gives must be the CNAME's.
func (s *validation) redirection(msg *dns.Msg, zone string, keys []*dns.DNSKEY, cname *dns.CNAME) (optOut bool, err error) {
	name := dns.CanonicalName(cname.Hdr.Name)
	for _, rr := range msg.Answer {
		d, ok := rr.(*dns.DNAME)
		if !ok || !isIN(rr) {
			continue
		}
		owner := dns.CanonicalName(d.Hdr.Name)
		if owner == name || !dns.IsSubDomain(owner, name) {
			continue
		}
		sig, err := verifySet([]dns.RR{d}, msg.Answer, keys, zone, s.at)
		if err != nil {
			return false, err
		}
		under := dns.SplitDomainName(name)[:dns.CountLabel(name)-dns.CountLabel(owner)]
		want := strings.Join(under, ".") + "."
		if target := dns.CanonicalName(d.Target); target != "." {
			want += target
		}
		if int(sig.Labels) != ownerLabels(owner) || dns.CanonicalName(cname.Target) != want {
			return false, bogusf("the CNAME record at %s is not the one the DNAME record at %s gives", name, owner)
		}
		return false, nil
	}
	return s.positive(msg, zone, keys, recordsAt(msg, name, dns.TypeCNAME))
}

// chain validates the keys of each zone of cuts, from the trusted keys down,
// and returns what holds for the last. Below an insecure zone every zone is
// insecure.
func (s *validation) chain(ctx context.Context, cuts []zoneCut) (zoneTrust, error) {
	var trust zoneTrust
	for i, cut := range cuts {
		known, ok := s.zones[cut.zone]
		if !ok {
			var err error
			if i == 0 {
				known, err = s.trusted(ctx, cut)
			} else {
				known, err = s.delegated(ctx, cuts[i-1], trust.keys, cut)
			}
			if err != nil {
				return zoneTrust{}, err
			}
			s.zones[cut.zone] = known
		}
		if trust = known; !trust.secure() {
			break
		}
	}
	return trust, nil
}

// trusted validates the keys of the zone the chain starts at: its key set is
// signed by a trusted key.
func (s *validation) trusted(ctx context.Context, cut zoneCut) (zoneTrust, error) {
	var anchors []*dns.DNSKEY
	for _, a := range s.anchors {
		if ownerIs(a, cut.zone) {
			anchors = append(anchors, a)
		}
	}
	if len(anchors) == 0 {
		return zoneTrust{}, fmt.Errorf("no trusted key for zone %s", cut.zone)
	}
	anchors = slices.DeleteFunc(anchors, func(a *dns.DNSKEY) bool { return !keyChecked(a) })
	if len(anchors) == 0 {
		return zoneTrust{}, nil
	}
	set, msg, err := s.keySet(ctx, cut)
	if err != nil {
		return zoneTrust{}, err
	}
	var entry []*dns.DNSKEY
	for _, k := range set {
		if slices.ContainsFunc(anchors, func(a *dns.DNSKEY) bool {
			return a.Algorithm == k.Algorithm && a.PublicKey == k.PublicKey
		}) {
			entry = append(entry, k)
		}
	}
	return s.signedKeys(cut.zone, set, entry, msg)
}

// delegated validates the keys of child, a zone delegated by parent, whose
// validated keys are given. The parent signs the child's DS records, and a
// key one of them names signs the child's key set. A delegation the parent
// proves has no DS record, or whose DS records name only digests or
// algorithms the resolver does not follow, is insecure.
func (s *validation) delegated(ctx context.Context, parent zoneCut, keys []*dns.DNSKEY, child zoneCut) (zoneTrust, error) {
	msg, below, _, err := s.walker.queryZone(ctx, &s.st, parent, child.zone, dns.TypeDS)
	if err != nil {
		return zoneTrust{}, err
	}
	if below != "" {
		return zoneTrust{}, fmt.Errorf("zone %s refers its DS question for %s to %s", parent.zone, child.zone, below)
	}
	rrset := recordsAt(msg, child.zone, dns.TypeDS)
	if len(rrset) == 0 {
		return zoneTrust{}, newDenial(msg, parent.zone, keys, s.at).unsignedDelegation(child.zone)
	}
	sig, err := verifySet(rrset, msg.Answer, keys, parent.zone, s.at)
	if err != nil {
		return zoneTrust{}, err
	}
	if int(sig.Labels) != ownerLabels(child.zone) {
		return zoneTrust{}, bogusf("the DS records of %s are expanded from a wildcard", child.zone)
	}
	var follow []*dns.DS
	for _, rr := range rrset {
		if ds, ok := rr.(*dns.DS); ok && dsDigestFollowed(ds.DigestType) && numberChecked(ds.Algorithm) {
			follow = append(follow, ds)
		}
	}
	if len(follow) == 0 {
		return zoneTrust{}, nil
	}

	set, msg, err := s.keySet(ctx, child)
	if err != nil {
		return zoneTrust{}, err
	}
	// A DS record of number 254 does not say which algorithm it names; the
	// key it matches does. When every DS record left matches a key of an
	// algorithm the resolver does not check, the zone is insecure. A DS
	// record that matches no key never makes it so.
	var entry []*dns.DNSKEY
	unchecked := 0
	for _, ds := range follow {
		for _, k := range set {
			if !dsMatches(ds, k) {
				continue
			}
			if keyChecked(k) {
				entry = append(entry, k)
			} else {
				unchecked++
			}
			break
		}
	}
	if unchecked == len(follow) {
		return zoneTrust{}, nil
	}
	return s.signedKeys(child.zone, set, entry, msg)
}

// keySet asks a zone's servers for its keys.
func (s *validation) keySet(ctx context.Context, cut zoneCut) ([]*dns.DNSKEY, *dns.Msg, error) {
	msg, _, _, err := s.walker.queryZone(ctx, &s.st, cut, cut.zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, nil, err
	}
	var set []*dns.DNSKEY
	for _, rr := range recordsAt(msg, cut.zone, dns.TypeDNSKEY) {
		if k, ok := rr.(*dns.DNSKEY); ok {
			set = append(set, k)
		}
	}
	return set, msg, nil
}

// signedKeys returns the keys of a zone that may sign its data, once one of
// entry, the keys trusted from above, signs the whole set.
func (s *validation) signedKeys(zone string, set, entry []*dns.DNSKEY, msg *dns.Msg) (zoneTrust, error) {
	if len(entry) == 0 {
		return zoneTrust{}, bogusf("no key of zone %s is one its parent or a trusted key names", zone)
	}
	if _, err := verifySet(recordsAt(msg, zone, dns.TypeDNSKEY), msg.Answer, entry, zone, s.at); err != nil {
		return zoneTrust{}, err
	}
	keys := slices.DeleteFunc(slices.Clone(set), func(k *dns.DNSKEY) bool { return zoneKey(k) != nil })
	return zoneTrust{keys: keys}, nil
}

// verifySet checks that one of keys, the keys of zone, signs rrset with a
// signature in from, and returns that signature. The failure is bogus and
// says why each signature failed.
func verifySet(rrset, from []dns.RR, keys []*dns.DNSKEY, zone string, now time.Time) (*dns.RRSIG, error) {
	h := rrset[0].Header()
	owner := dns.CanonicalName(h.Name)
	var failed error
	for _, rr := range from {
		sig, ok := rr.(*dns.RRSIG)
		if !ok || sig.TypeCovered != h.Rrtype || !isIN(rr) || !ownerIs(rr, owner) ||
			dns.CanonicalName(sig.SignerName) != zone {
			continue
		}
		for _, k := range keys {
			if k.Algorithm != sig.Algorithm || k.KeyTag() != sig.KeyTag {
				continue
			}
			err := verifyRRSIG(sig, k, rrset, now)
			if err == nil {
				return sig, nil
			}
			failed = errors.Join(failed, err)
		}
	}
	if failed == nil {
		failed = errors.New("no signature by a key of the zone")
	}
	return nil, bogusf("%s %s in zone %s: %w", owner, dns.TypeToString[h.Rrtype], zone, failed)
}
