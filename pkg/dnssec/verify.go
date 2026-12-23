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
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSKEY flags and protocol (RFC 4034, section 2.1; RFC 5011, section 3).
const (
	flagZoneKey    = 0x0100
	flagRevoked    = 0x0080
	protocolDNSSEC = 3
)

// keyBytes returns a DNSKEY's public key field, decoded.
func keyBytes(key *dns.DNSKEY) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("dnskey %s tag %d: public key is not base64: %w", key.Hdr.Name, key.KeyTag(), err)
	}
	return b, nil
}

// zoneKey reports why key may not sign a zone's data, or nil when it may:
// the zone-key flag set, not revoked, protocol 3.
func zoneKey(key *dns.DNSKEY) error {
	switch {
	case key.Flags&flagZoneKey == 0:
		return errors.New("the key is not a zone key")
	case key.Flags&flagRevoked != 0:
		return errors.New("the key is revoked")
	case key.Protocol != protocolDNSSEC:
		return fmt.Errorf("the key's protocol is %d, not 3", key.Protocol)
	}
	return nil
}

// verifyRRSIG checks that sig, made by key, signs rrset and is valid at now.
// rrset is one record set: one owner, one type, class IN. Every failure is
// an error; errors.Is(err, errUncheckedAlgorithm) holds when the key's
// algorithm is one the resolver does not check.
func verifyRRSIG(sig *dns.RRSIG, key *dns.DNSKEY, rrset []dns.RR, now time.Time) error {
	if len(rrset) == 0 {
		return errors.New("dnssec: no records to check the signature over")
	}
	h := rrset[0].Header()
	owner := dns.CanonicalName(h.Name)
	fail := func(format string, a ...any) error {
		lead := []any{owner, dns.TypeToString[h.Rrtype], sig.SignerName, sig.KeyTag}
		return fmt.Errorf("dnssec: rrsig over %s %s by %s tag %d: "+format, append(lead, a...)...)
	}
	for _, rr := range rrset[1:] {
		if !ownerIs(rr, owner) || rr.Header().Rrtype != h.Rrtype || rr.Header().Class != h.Class {
			return fail("the records are not one record set")
		}
	}
	signer := dns.CanonicalName(sig.SignerName)
	switch {
	case h.Class != dns.ClassINET || sig.Hdr.Class != dns.ClassINET:
		return fail("the class is not IN")
	case !ownerIs(sig, owner):
		return fail("the signature's owner is %s", sig.Hdr.Name)
	case sig.TypeCovered != h.Rrtype:
		return fail("the signature covers %s", dns.TypeToString[sig.TypeCovered])
	case int(sig.Labels) > ownerLabels(owner):
		return fail("the signature's label count %d exceeds the owner's", sig.Labels)
	case !dns.IsSubDomain(signer, owner):
		return fail("the owner is not at or under the signer")
	case !ownerIs(key, signer):
		return fail("the key is %s's, not the signer's", key.Hdr.Name)
	case sig.Algorithm != key.Algorithm:
		return fail("the signature's algorithm %d is not the key's %d", sig.Algorithm, key.Algorithm)
	case sig.KeyTag != key.KeyTag():
		return fail("the key's tag is %d", key.KeyTag())
	case !sig.ValidityPeriod(now):
		return fail("the signature is not valid at %s", now.UTC().Format(time.RFC3339))
	}
	if err := zoneKey(key); err != nil {
		return fail("%w", err)
	}
	raw, err := keyBytes(key)
	if err != nil {
		return fail("%w", err)
	}
	alg, pub, err := keyAlgorithm(key.Algorithm, raw)
	if err != nil {
		return fail("%w", err)
	}
	sigRaw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		return fail("the signature is not base64: %w", err)
	}
	body, err := sigBody(alg, sigRaw)
	if err != nil {
		return fail("%w", err)
	}
	data, err := signedData(sig, rrset)
	if err != nil {
		return fail("%w", err)
	}
	if err := alg.verify(pub, data, body); err != nil {
		return fail("%s: %w", alg.name, err)
	}
	return nil
}

// ownerLabels returns the labels of owner a signature's label count counts:
// the root and a leading wildcard label are not counted.
func ownerLabels(owner string) int {
	n := dns.CountLabel(owner)
	if strings.HasPrefix(owner, "*.") {
		n--
	}
	return n
}

// signedData returns the data a signature signs (RFC 4034, section 3.1.8.1):
// the signature's fields but the signature itself, then each record of rrset
// in canonical form and canonical order, duplicates dropped. A record whose
// owner has more labels than the signature counts is signed under the
// wildcard it was expanded from.
func signedData(sig *dns.RRSIG, rrset []dns.RR) ([]byte, error) {
	head := dns.Copy(sig).(*dns.RRSIG)
	head.Signature = ""
	head.SignerName = dns.CanonicalName(head.SignerName)
	out, err := rdata(head)
	if err != nil {
		return nil, fmt.Errorf("pack the signature's fields: %w", err)
	}

	owner := dns.CanonicalName(rrset[0].Header().Name)
	if labels := dns.SplitDomainName(owner); len(labels) > int(sig.Labels) {
		owner = "*." + dns.Fqdn(strings.Join(labels[len(labels)-int(sig.Labels):], "."))
		if sig.Labels == 0 {
			owner = "*."
		}
	}
	ownerWire := make([]byte, 256)
	n, err := dns.PackDomainName(owner, ownerWire, 0, nil, false)
	if err != nil {
		return nil, fmt.Errorf("pack owner %s: %w", owner, err)
	}
	ownerWire = ownerWire[:n]

	rds := make([][]byte, 0, len(rrset))
	for _, rr := range rrset {
		rd, err := rdata(canonicalRR(rr))
		if err != nil {
			return nil, fmt.Errorf("pack a record of %s: %w", owner, err)
		}
		rds = append(rds, rd)
	}
	slices.SortFunc(rds, bytes.Compare)
	rds = slices.CompactFunc(rds, bytes.Equal)

	h := rrset[0].Header()
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:], h.Rrtype)
	binary.BigEndian.PutUint16(fixed[2:], h.Class)
	binary.BigEndian.PutUint32(fixed[4:], sig.OrigTtl)
	for _, rd := range rds {
		binary.BigEndian.PutUint16(fixed[8:], uint16(len(rd)))
		out = append(out, ownerWire...)
		out = append(out, fixed[:]...)
		out = append(out, rd...)
	}
	return out, nil
}

// rdata returns rr's RDATA in wire form, no name compressed.
func rdata(rr dns.RR) ([]byte, error) {
	c := dns.Copy(rr)
	c.Header().Name = "."
	buf := make([]byte, dns.Len(c)+1)
	n, err := dns.PackRR(c, buf, 0, nil, false)
	if err != nil {
		return nil, err
	}
	// The root owner is one byte, then type, class, TTL and RDLENGTH.
	return buf[11:n], nil
}

// canonicalRR returns a copy of rr with the domain names in its RDATA in
// lower case, for the types RFC 4034 (section 6.2) and RFC 6840 (section
// 5.1) list.
func canonicalRR(rr dns.RR) dns.RR {
	c := dns.Copy(rr)
	lc := dns.CanonicalName
	switch r := c.(type) {
	case *dns.NS:
		r.Ns = lc(r.Ns)
	case *dns.CNAME:
		r.Target = lc(r.Target)
	case *dns.DNAME:
		r.Target = lc(r.Target)
	case *dns.PTR:
		r.Ptr = lc(r.Ptr)
	case *dns.MX:
		r.Mx = lc(r.Mx)
	case *dns.SOA:
		r.Ns, r.Mbox = lc(r.Ns), lc(r.Mbox)
	case *dns.SRV:
		r.Target = lc(r.Target)
	case *dns.NAPTR:
		r.Replacement = lc(r.Replacement)
	case *dns.KX:
		r.Exchanger = lc(r.Exchanger)
	case *dns.AFSDB:
		r.Hostname = lc(r.Hostname)
	case *dns.RT:
		r.Host = lc(r.Host)
	case *dns.PX:
		r.Map822, r.Mapx400 = lc(r.Map822), lc(r.Mapx400)
	case *dns.MINFO:
		r.Rmail, r.Email = lc(r.Rmail), lc(r.Email)
	case *dns.RP:
		r.Mbox, r.Txt = lc(r.Mbox), lc(r.Txt)
	case *dns.MB:
		r.Mb = lc(r.Mb)
	case *dns.MG:
		r.Mg = lc(r.Mg)
	case *dns.MR:
		r.Mr = lc(r.Mr)
	case *dns.MD:
		r.Md = lc(r.Md)
	case *dns.MF:
		r.Mf = lc(r.Mf)
	}
	return c
}

// dsDigestFollowed reports whether the resolver follows a DS record of
// digest type t: SHA-256 and SHA-384. A DS record of SHA-1 is not followed in
// any build, so a delegation whose DS records are all SHA-1 is as one with
// none it can follow (docs/plans/3595.md, slice validation).
func dsDigestFollowed(t uint8) bool {
	return t == dns.SHA256 || t == dns.SHA384
}

// dsMatches reports whether ds, a DS record the resolver follows, names key:
// the same owner, algorithm and key tag, and a digest of the key that
// equals the record's.
func dsMatches(ds *dns.DS, key *dns.DNSKEY) bool {
	if !dsDigestFollowed(ds.DigestType) || ds.Algorithm != key.Algorithm ||
		ds.KeyTag != key.KeyTag() || !ownerIs(key, dns.CanonicalName(ds.Hdr.Name)) {
		return false
	}
	got := key.ToDS(ds.DigestType)
	return got != nil && strings.EqualFold(got.Digest, ds.Digest)
}
