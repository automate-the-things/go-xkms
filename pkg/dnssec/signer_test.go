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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/miekg/dns"
)

// testKey is a zone's signing key in a test: its DNSKEY record and a
// function that signs data under it, the signature in its DNSKEY form
// without any object identifier prefix.
type testKey struct {
	alg    *sigAlgorithm
	dnskey *dns.DNSKEY
	sign   func(data []byte) []byte
}

// newTestKey generates a zone key for zone under the checked algorithm a.
func newTestKey(t testing.TB, zone string, a *sigAlgorithm) *testKey {
	t.Helper()
	var pub []byte
	var sign func([]byte) []byte
	must := func(err error) {
		if err != nil {
			t.Fatalf("generate a %s key: %v", a.name, err)
		}
	}
	switch a.name {
	case "RSA-SHA256", "RSA-SHA512":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		must(err)
		h := crypto.SHA256
		if a.number == dns.RSASHA512 {
			h = crypto.SHA512
		}
		pub = append([]byte{3}, big.NewInt(int64(k.E)).Bytes()...)
		pub = append(pub, k.N.Bytes()...)
		sign = func(data []byte) []byte {
			d := h.New()
			d.Write(data)
			s, err := rsa.SignPKCS1v15(rand.Reader, k, h, d.Sum(nil))
			must(err)
			return s
		}
	case "ECDSA-P256", "ECDSA-P384", "ECDSA-P521":
		curve, h := elliptic.P256(), crypto.SHA256
		switch a.name {
		case "ECDSA-P384":
			curve, h = elliptic.P384(), crypto.SHA384
		case "ECDSA-P521":
			curve, h = elliptic.P521(), crypto.SHA512
		}
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		must(err)
		b, err := k.PublicKey.Bytes()
		must(err)
		pub = b[1:]
		size := (curve.Params().BitSize + 7) / 8
		sign = func(data []byte) []byte {
			d := h.New()
			d.Write(data)
			r, s, err := ecdsa.Sign(rand.Reader, k, d.Sum(nil))
			must(err)
			out := make([]byte, 2*size)
			r.FillBytes(out[:size])
			s.FillBytes(out[size:])
			return out
		}
	case "Ed25519":
		p, k, err := ed25519.GenerateKey(rand.Reader)
		must(err)
		pub = p
		sign = func(data []byte) []byte { return ed25519.Sign(k, data) }
	case "Ed448":
		p, k, err := ed448.GenerateKey(rand.Reader)
		must(err)
		pub = p
		sign = func(data []byte) []byte { return ed448.Sign(k, data, "") }
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		params := map[string]mldsa.Parameters{
			"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87(),
		}[a.name]
		k, err := mldsa.GenerateKey(params)
		must(err)
		pub = k.PublicKey().Bytes()
		sign = func(data []byte) []byte {
			s, err := k.Sign(nil, data, nil)
			must(err)
			return s
		}
	default:
		t.Fatalf("no test key for %s", a.name)
	}
	if a.oid != nil {
		pub = append(oidPrefix(a.oid), pub...)
	}
	return &testKey{
		alg: a,
		dnskey: &dns.DNSKEY{
			Hdr:       dns.RR_Header{Name: dns.CanonicalName(zone), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
			Flags:     flagZoneKey,
			Protocol:  protocolDNSSEC,
			Algorithm: a.number,
			PublicKey: base64.StdEncoding.EncodeToString(pub),
		},
		sign: sign,
	}
}

// signRRset returns the key's signature over rrset, valid from an hour
// before now to an hour after.
func (k *testKey) signRRset(t testing.TB, rrset []dns.RR, now time.Time) *dns.RRSIG {
	t.Helper()
	h := rrset[0].Header()
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: h.Ttl},
		TypeCovered: h.Rrtype,
		Algorithm:   k.alg.number,
		Labels:      uint8(ownerLabels(dns.CanonicalName(h.Name))),
		OrigTtl:     h.Ttl,
		Expiration:  uint32(now.Add(time.Hour).Unix()),
		Inception:   uint32(now.Add(-time.Hour).Unix()),
		KeyTag:      k.dnskey.KeyTag(),
		SignerName:  k.dnskey.Hdr.Name,
	}
	data, err := signedData(sig, rrset)
	if err != nil {
		t.Fatalf("signed data: %v", err)
	}
	s := k.sign(data)
	if k.alg.oid != nil {
		s = append(oidPrefix(k.alg.oid), s...)
	}
	sig.Signature = base64.StdEncoding.EncodeToString(s)
	return sig
}

// testRRs parses records in zone-file form.
func testRRs(t testing.TB, lines ...string) []dns.RR {
	t.Helper()
	var out []dns.RR
	for _, l := range lines {
		rr, err := dns.NewRR(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		out = append(out, rr)
	}
	return out
}
