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
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// algByName returns the table's row for a go-xkms algorithm name.
func algByName(t testing.TB, name string) *sigAlgorithm {
	t.Helper()
	for i := range sigAlgorithms {
		if sigAlgorithms[i].name == name {
			return &sigAlgorithms[i]
		}
	}
	t.Fatalf("no algorithm %s in the table", name)
	return nil
}

// TestSigAlgorithmsTable pins the table to the plan's numbers: every checked
// algorithm, and number 254 only with an object identifier.
func TestSigAlgorithmsTable(t *testing.T) {
	want := map[string]uint8{
		"RSA-SHA256": 8, "RSA-SHA512": 10, "ECDSA-P256": 13, "ECDSA-P384": 14,
		"Ed25519": 15, "Ed448": 16, "ML-DSA-44": 18,
		"ECDSA-P521": 254, "ML-DSA-65": 254, "ML-DSA-87": 254,
	}
	if len(sigAlgorithms) != len(want) {
		t.Fatalf("the table has %d rows, want %d", len(sigAlgorithms), len(want))
	}
	for _, a := range sigAlgorithms {
		if want[a.name] != a.number {
			t.Errorf("%s has number %d, want %d", a.name, a.number, want[a.name])
		}
		if (a.number == algPrivateOID) != (a.oid != nil) {
			t.Errorf("%s: an object identifier belongs to number 254 and only to it", a.name)
		}
	}
}

// TestVerifyRRSIGEveryCheckedAlgorithm checks a signature in every checked
// algorithm, and refuses one over changed data, by another key, or out of
// its validity period.
func TestVerifyRRSIGEveryCheckedAlgorithm(t *testing.T) {
	now := time.Now()
	for i := range sigAlgorithms {
		a := &sigAlgorithms[i]
		t.Run(a.name, func(t *testing.T) {
			k := newTestKey(t, "Example.", a)
			rrset := testRRs(t, "WWW.example. 300 IN A 192.0.2.2", "www.example. 300 IN A 192.0.2.1")
			sig := k.signRRset(t, rrset, now)
			if err := verifyRRSIG(sig, k.dnskey, rrset, now); err != nil {
				t.Fatalf("a good signature: %v", err)
			}
			// The order of the records and a duplicate do not change the signed data.
			again := append([]dns.RR{rrset[1], rrset[0]}, dns.Copy(rrset[0]))
			if err := verifyRRSIG(sig, k.dnskey, again, now); err != nil {
				t.Fatalf("the same set reordered: %v", err)
			}
			changed := testRRs(t, "www.example. 300 IN A 192.0.2.1", "www.example. 300 IN A 192.0.2.3")
			if err := verifyRRSIG(sig, k.dnskey, changed, now); err == nil {
				t.Fatal("a signature over changed records verified")
			}
			other := newTestKey(t, "example.", a)
			forged := *sig
			forged.KeyTag = other.dnskey.KeyTag()
			if err := verifyRRSIG(&forged, other.dnskey, rrset, now); err == nil {
				t.Fatal("a signature verified under another key")
			}
			if err := verifyRRSIG(sig, k.dnskey, rrset, now.Add(2*time.Hour)); err == nil {
				t.Fatal("an expired signature verified")
			}
		})
	}
}

// TestSignedDataMatchesMiekg checks the signed data against miekg/dns's own
// signer and checker, for the numbers it has: a set with upper-case names in
// its RDATA, and a wildcard answer.
func TestSignedDataMatchesMiekg(t *testing.T) {
	now := time.Now()
	type signer struct {
		alg  uint8
		priv crypto.Signer
		pub  string
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for _, s := range []signer{
		{alg: dns.RSASHA256, priv: rsaKey}, {alg: dns.RSASHA512, priv: rsaKey},
		{alg: dns.ECDSAP256SHA256, priv: p256}, {alg: dns.ECDSAP384SHA384, priv: p384},
		{alg: dns.ED25519, priv: ed},
	} {
		t.Run(dns.AlgorithmToString[s.alg], func(t *testing.T) {
			key := &dns.DNSKEY{
				Hdr:   dns.RR_Header{Name: "example.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
				Flags: flagZoneKey, Protocol: protocolDNSSEC, Algorithm: s.alg,
			}
			key.PublicKey = publicKeyOf(t, s.priv)
			for _, tc := range []struct {
				name     string
				signed   []dns.RR
				answered []dns.RR
			}{
				{
					name:     "upper-case rdata",
					signed:   testRRs(t, "example. 300 IN MX 10 MAIL.Example.", "example. 300 IN MX 20 mx2.EXAMPLE."),
					answered: testRRs(t, "example. 300 IN MX 10 MAIL.Example.", "example. 300 IN MX 20 mx2.EXAMPLE."),
				},
				{
					name:     "wildcard",
					signed:   testRRs(t, "*.example. 300 IN TXT \"w\""),
					answered: testRRs(t, "a.b.example. 300 IN TXT \"w\""),
				},
			} {
				sig := &dns.RRSIG{
					Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix()),
					KeyTag: key.KeyTag(), SignerName: key.Hdr.Name, Algorithm: s.alg,
				}
				if err := sig.Sign(s.priv, tc.signed); err != nil {
					t.Fatalf("%s: miekg sign: %v", tc.name, err)
				}
				sig.Hdr.Name = tc.answered[0].Header().Name
				if err := verifyRRSIG(sig, key, tc.answered, now); err != nil {
					t.Errorf("%s: a miekg signature did not verify: %v", tc.name, err)
				}
			}
			// And miekg checks a signature made over this package's signed data.
			tk := &testKey{alg: algByNumber(t, s.alg), dnskey: key, sign: func(data []byte) []byte {
				return signWith(t, s.priv, s.alg, data)
			}}
			rrset := testRRs(t, "example. 300 IN NS NS1.Example.", "example. 300 IN NS ns2.example.")
			sig := tk.signRRset(t, rrset, now)
			if err := sig.Verify(key, rrset); err != nil {
				t.Errorf("miekg did not verify this package's signature: %v", err)
			}
		})
	}
}

func algByNumber(t testing.TB, n uint8) *sigAlgorithm {
	t.Helper()
	for i := range sigAlgorithms {
		if sigAlgorithms[i].number == n {
			return &sigAlgorithms[i]
		}
	}
	t.Fatalf("no algorithm number %d in the table", n)
	return nil
}

// publicKeyOf returns priv's public key in its DNSKEY form, base64.
func publicKeyOf(t testing.TB, priv crypto.Signer) string {
	t.Helper()
	var b []byte
	switch p := priv.Public().(type) {
	case *rsa.PublicKey:
		b = append([]byte{byte(len(big.NewInt(int64(p.E)).Bytes()))}, big.NewInt(int64(p.E)).Bytes()...)
		b = append(b, p.N.Bytes()...)
	case *ecdsa.PublicKey:
		u, err := p.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		b = u[1:]
	case ed25519.PublicKey:
		b = p
	default:
		t.Fatalf("no public key form for %T", priv)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// signWith signs data the way number alg does, in the DNSKEY signature form.
func signWith(t testing.TB, priv crypto.Signer, alg uint8, data []byte) []byte {
	t.Helper()
	h := map[uint8]crypto.Hash{
		dns.RSASHA256: crypto.SHA256, dns.RSASHA512: crypto.SHA512,
		dns.ECDSAP256SHA256: crypto.SHA256, dns.ECDSAP384SHA384: crypto.SHA384,
	}[alg]
	digest := data
	if h != 0 {
		d := h.New()
		d.Write(data)
		digest = d.Sum(nil)
	}
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			t.Fatal(err)
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out
	default:
		sig, err := priv.Sign(rand.Reader, digest, h)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

// TestUncheckedAlgorithmsNeverValidate checks that the forbidden numbers,
// numbers 17 and 23, and number 254 under an unknown object identifier are
// not checked, and that a good signature under one never validates.
func TestUncheckedAlgorithmsNeverValidate(t *testing.T) {
	for _, n := range []uint8{1, 3, 5, 6, 7, 12, 17, 23, 0, 2, 253} {
		if _, _, err := keyAlgorithm(n, make([]byte, 64)); !errors.Is(err, errUncheckedAlgorithm) {
			t.Errorf("number %d: got %v, want an unchecked algorithm", n, err)
		}
	}
	unknown := append(oidPrefix([]int{1, 2, 3, 4}), make([]byte, 32)...)
	if _, _, err := keyAlgorithm(algPrivateOID, unknown); !errors.Is(err, errUncheckedAlgorithm) {
		t.Errorf("number 254 under an unknown identifier: got %v", err)
	}
	if _, _, err := keyAlgorithm(algPrivateOID, []byte{40, 6}); !errors.Is(err, errUncheckedAlgorithm) {
		t.Errorf("number 254 with a truncated identifier: got %v", err)
	}

	// RSA with SHA-1 (number 5), signed and checkable by miekg/dns.
	now := time.Now()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key := &dns.DNSKEY{
		Hdr:   dns.RR_Header{Name: "example.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: flagZoneKey, Protocol: protocolDNSSEC, Algorithm: dns.RSASHA1,
	}
	key.PublicKey = publicKeyOf(t, k)
	rrset := testRRs(t, "www.example. 300 IN A 192.0.2.1")
	sig := &dns.RRSIG{
		Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix()),
		KeyTag: key.KeyTag(), SignerName: "example.", Algorithm: dns.RSASHA1,
	}
	if err := sig.Sign(k, rrset); err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(key, rrset); err != nil {
		t.Fatalf("miekg does not check the number-5 signature, so the test proves nothing: %v", err)
	}
	if err := verifyRRSIG(sig, key, rrset, now); !errors.Is(err, errUncheckedAlgorithm) {
		t.Fatalf("a number-5 signature: got %v, want an unchecked algorithm", err)
	}
}

// TestStrictFIPSDoesNotCheckEd448 checks that a strict FIPS build reads
// number 16 as unchecked and still checks the others.
func TestStrictFIPSDoesNotCheckEd448(t *testing.T) {
	now := time.Now()
	ed448Key := newTestKey(t, "example.", algByName(t, "Ed448"))
	ed25519Key := newTestKey(t, "example.", algByName(t, "Ed25519"))
	rrset := testRRs(t, "www.example. 300 IN A 192.0.2.1")
	sig448 := ed448Key.signRRset(t, rrset, now)
	sig25519 := ed25519Key.signRRset(t, rrset, now)

	saved := strictFIPS
	t.Cleanup(func() { strictFIPS = saved })
	strictFIPS = func() bool { return true }
	if err := verifyRRSIG(sig448, ed448Key.dnskey, rrset, now); !errors.Is(err, errUncheckedAlgorithm) {
		t.Errorf("Ed448 under a strict FIPS build: got %v, want an unchecked algorithm", err)
	}
	if err := verifyRRSIG(sig25519, ed25519Key.dnskey, rrset, now); err != nil {
		t.Errorf("Ed25519 under a strict FIPS build: %v", err)
	}
}

// TestPrivateOIDSignatureMustCarryTheKeysIdentifier refuses a number-254
// signature led by another algorithm's identifier, or by none.
func TestPrivateOIDSignatureMustCarryTheKeysIdentifier(t *testing.T) {
	now := time.Now()
	k := newTestKey(t, "example.", algByName(t, "ML-DSA-65"))
	rrset := testRRs(t, "www.example. 300 IN A 192.0.2.1")
	sig := k.signRRset(t, rrset, now)
	raw, _ := base64.StdEncoding.DecodeString(sig.Signature)
	body := raw[len(oidPrefix(oidMLDSA65)):]
	for name, s := range map[string][]byte{
		"ML-DSA-87's identifier": append(oidPrefix(oidMLDSA87), body...),
		"no identifier":          body,
	} {
		bad := *sig
		bad.Signature = base64.StdEncoding.EncodeToString(s)
		if err := verifyRRSIG(&bad, k.dnskey, rrset, now); err == nil {
			t.Errorf("a signature led by %s verified", name)
		}
	}
}

// TestVerifyRRSIGRefusesKeysThatMayNotSign refuses a key without the zone
// flag, a revoked key, and a key of the wrong protocol.
func TestVerifyRRSIGRefusesKeysThatMayNotSign(t *testing.T) {
	now := time.Now()
	for name, change := range map[string]func(*dns.DNSKEY){
		"not a zone key": func(k *dns.DNSKEY) { k.Flags = 0 },
		"revoked":        func(k *dns.DNSKEY) { k.Flags |= flagRevoked },
		"protocol 2":     func(k *dns.DNSKEY) { k.Protocol = 2 },
	} {
		k := newTestKey(t, "example.", algByName(t, "Ed25519"))
		change(k.dnskey)
		rrset := testRRs(t, "www.example. 300 IN A 192.0.2.1")
		sig := k.signRRset(t, rrset, now)
		if err := verifyRRSIG(sig, k.dnskey, rrset, now); err == nil {
			t.Errorf("%s: the signature verified", name)
		}
	}
}

// TestDSMatches follows a DS record of SHA-256 or SHA-384 that names the key,
// and no SHA-1 one.
func TestDSMatches(t *testing.T) {
	k := newTestKey(t, "sub.example.", algByName(t, "ECDSA-P256"))
	for _, dt := range []uint8{dns.SHA256, dns.SHA384} {
		if ds := k.dnskey.ToDS(dt); !dsMatches(ds, k.dnskey) {
			t.Errorf("digest type %d: the key's own DS record does not match", dt)
		}
	}
	if ds := k.dnskey.ToDS(dns.SHA1); dsMatches(ds, k.dnskey) {
		t.Error("a SHA-1 DS record is followed")
	}
	ds := k.dnskey.ToDS(dns.SHA256)
	flip := "0"
	if ds.Digest[len(ds.Digest)-1] == '0' {
		flip = "1"
	}
	ds.Digest = ds.Digest[:len(ds.Digest)-1] + flip
	if dsMatches(ds, k.dnskey) {
		t.Error("a DS record with another digest matches")
	}
	other := newTestKey(t, "sub.example.", algByName(t, "ECDSA-P256"))
	if dsMatches(other.dnskey.ToDS(dns.SHA256), k.dnskey) {
		t.Error("another key's DS record matches")
	}
}
