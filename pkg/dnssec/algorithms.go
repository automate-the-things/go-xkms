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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/miekg/dns"
)

// The DNSSEC algorithm numbers the resolver checks that miekg/dns does not
// name (docs/plans/3595.md, "Algorithm numbers").
const (
	// algMLDSA44 is ML-DSA-44. The number comes from a specification that
	// is still a draft; it is this one constant.
	algMLDSA44 uint8 = 18
	// algPrivateOID is the private-use number: the algorithm's object
	// identifier leads the public key and the signature (RFC 4034,
	// appendix A.1.1).
	algPrivateOID uint8 = dns.PRIVATEOID
)

// sigAlgorithm is one algorithm the resolver checks: the go-xkms algorithm,
// its DNSSEC number and, under number 254, its object identifier.
type sigAlgorithm struct {
	// name is the go-xkms algorithm name.
	name string
	// number is the DNSSEC algorithm number.
	number uint8
	// oid is the object identifier that leads the key and the signature
	// under number 254; nil for every other number.
	oid asn1.ObjectIdentifier
	// fipsOnly is false for an algorithm the FIPS module lacks: a strict
	// FIPS build does not check it, so it reads as absent.
	fipsOnly bool
	// verify checks sig over data under key, the key and the signature
	// without any object identifier prefix.
	verify func(key, data, sig []byte) error
}

// sigAlgorithms is the one table of the algorithms the resolver checks. A
// number not in it, the forbidden numbers 1, 3, 5, 6, 7 and 12 and numbers
// 17 and 23 among them, is never checked: a signature under it never
// validates and a zone signed only with it reads insecure.
var sigAlgorithms = []sigAlgorithm{
	{name: "RSA-SHA256", number: dns.RSASHA256, fipsOnly: true, verify: verifyRSA(crypto.SHA256)},
	{name: "RSA-SHA512", number: dns.RSASHA512, fipsOnly: true, verify: verifyRSA(crypto.SHA512)},
	{name: "ECDSA-P256", number: dns.ECDSAP256SHA256, fipsOnly: true, verify: verifyECDSA(elliptic.P256(), crypto.SHA256)},
	{name: "ECDSA-P384", number: dns.ECDSAP384SHA384, fipsOnly: true, verify: verifyECDSA(elliptic.P384(), crypto.SHA384)},
	{name: "Ed25519", number: dns.ED25519, fipsOnly: true, verify: verifyEd25519},
	{name: "Ed448", number: dns.ED448, verify: verifyEd448},
	{name: "ML-DSA-44", number: algMLDSA44, fipsOnly: true, verify: verifyMLDSA(mldsa.MLDSA44())},
	{name: "ECDSA-P521", number: algPrivateOID, oid: oidECDSAP521, fipsOnly: true, verify: verifyECDSA(elliptic.P521(), crypto.SHA512)},
	{name: "ML-DSA-65", number: algPrivateOID, oid: oidMLDSA65, fipsOnly: true, verify: verifyMLDSA(mldsa.MLDSA65())},
	{name: "ML-DSA-87", number: algPrivateOID, oid: oidMLDSA87, fipsOnly: true, verify: verifyMLDSA(mldsa.MLDSA87())},
}

// The object identifiers of the algorithms checked under number 254.
var (
	// oidECDSAP521 is ecdsa-with-SHA512 (RFC 5758); under number 254 its
	// curve is P-521.
	oidECDSAP521 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	// oidMLDSA65 and oidMLDSA87 are id-ml-dsa-65 and id-ml-dsa-87
	// (NIST Computer Security Objects Register).
	oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// strictFIPS reports whether the build runs under GODEBUG=fips140=only. It
// is a variable so a test can take the strict build's path.
var strictFIPS = fips140.Enforced

// errUncheckedAlgorithm marks a key or a signature under a number the
// resolver does not check: it never validates.
var errUncheckedAlgorithm = errors.New("dnssec: algorithm not checked")

// keyAlgorithm returns the checked algorithm of a DNSKEY's number and public
// key, and the public key without its object identifier prefix. It returns
// errUncheckedAlgorithm for a number, or an object identifier, the resolver
// does not check, Ed448 under a strict FIPS build included.
func keyAlgorithm(number uint8, key []byte) (*sigAlgorithm, []byte, error) {
	var oid asn1.ObjectIdentifier
	if number == algPrivateOID {
		var err error
		if oid, key, err = splitOID(key); err != nil {
			return nil, nil, fmt.Errorf("%w: number 254: %w", errUncheckedAlgorithm, err)
		}
	}
	for i := range sigAlgorithms {
		a := &sigAlgorithms[i]
		if a.number != number || !a.oid.Equal(oid) {
			continue
		}
		if !a.fipsOnly && strictFIPS() {
			return nil, nil, fmt.Errorf("%w: %s under a strict FIPS build", errUncheckedAlgorithm, a.name)
		}
		return a, key, nil
	}
	if oid != nil {
		return nil, nil, fmt.Errorf("%w: number 254 with object identifier %s", errUncheckedAlgorithm, oid)
	}
	return nil, nil, fmt.Errorf("%w: number %d", errUncheckedAlgorithm, number)
}

// keyChecked reports whether the resolver checks signatures of key's
// algorithm.
func keyChecked(key *dns.DNSKEY) bool {
	raw, err := keyBytes(key)
	if err != nil {
		return false
	}
	_, _, err = keyAlgorithm(key.Algorithm, raw)
	return err == nil
}

// numberChecked reports whether the resolver checks an algorithm of this
// DNSSEC number. Under number 254 the key says which one it is.
func numberChecked(number uint8) bool {
	for _, a := range sigAlgorithms {
		if a.number == number && (a.fipsOnly || !strictFIPS()) {
			return true
		}
	}
	return false
}

// splitOID splits the object identifier prefix off a number-254 key or
// signature: a length byte, then the identifier's DER encoding of that
// length.
func splitOID(b []byte) (asn1.ObjectIdentifier, []byte, error) {
	if len(b) < 1 || int(b[0]) == 0 || len(b) < 1+int(b[0]) {
		return nil, nil, errors.New("no object identifier prefix")
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(b[1:1+int(b[0])], &oid)
	if err != nil || len(rest) != 0 {
		return nil, nil, errors.New("the object identifier prefix is not one DER object identifier")
	}
	return oid, b[1+int(b[0]):], nil
}

// oidPrefix returns the length byte and the DER encoding of oid that lead a
// number-254 key or signature.
func oidPrefix(oid asn1.ObjectIdentifier) []byte {
	der, err := asn1.Marshal(oid)
	if err != nil || len(der) > 255 {
		panic(fmt.Sprintf("dnssec: object identifier %s cannot lead a key", oid))
	}
	return append([]byte{byte(len(der))}, der...)
}

// RSA public keys outside these sizes are not checked.
const (
	minRSABits = 1024
	maxRSABits = 4096
)

// verifyRSA checks an RSASSA-PKCS1-v1_5 signature under a key in the DNSKEY
// form of RFC 3110: the exponent's length, the exponent, the modulus.
func verifyRSA(h crypto.Hash) func(key, data, sig []byte) error {
	return func(key, data, sig []byte) error {
		pub, err := parseRSAKey(key)
		if err != nil {
			return err
		}
		d := h.New()
		d.Write(data)
		return rsa.VerifyPKCS1v15(pub, h, d.Sum(nil), sig)
	}
}

// parseRSAKey reads an RFC 3110 RSA public key.
func parseRSAKey(key []byte) (*rsa.PublicKey, error) {
	if len(key) < 1 {
		return nil, errors.New("rsa key is empty")
	}
	explen, off := int(key[0]), 1
	if explen == 0 {
		if len(key) < 3 {
			return nil, errors.New("rsa key is too short")
		}
		explen, off = int(key[1])<<8|int(key[2]), 3
	}
	if explen == 0 || explen > 4 || len(key) < off+explen+1 {
		return nil, errors.New("rsa key exponent is malformed")
	}
	exp, mod := key[off:off+explen], key[off+explen:]
	if exp[0] == 0 || mod[0] == 0 {
		return nil, errors.New("rsa key has a leading zero")
	}
	e := 0
	for _, b := range exp {
		e = e<<8 | int(b)
	}
	n := new(big.Int).SetBytes(mod)
	if bits := n.BitLen(); bits < minRSABits || bits > maxRSABits {
		return nil, fmt.Errorf("rsa key of %d bits is outside %d to %d", bits, minRSABits, maxRSABits)
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

// verifyECDSA checks an ECDSA signature, r then s, under a key that is the
// point's x then y (RFC 6605).
func verifyECDSA(curve elliptic.Curve, h crypto.Hash) func(key, data, sig []byte) error {
	size := (curve.Params().BitSize + 7) / 8
	return func(key, data, sig []byte) error {
		if len(key) != 2*size || len(sig) != 2*size {
			return fmt.Errorf("%s key or signature has the wrong size", curve.Params().Name)
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, append([]byte{4}, key...))
		if err != nil {
			return fmt.Errorf("%s key: %w", curve.Params().Name, err)
		}
		d := h.New()
		d.Write(data)
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(pub, d.Sum(nil), r, s) {
			return errors.New("ecdsa signature does not verify")
		}
		return nil
	}
}

// verifyEd25519 checks an Ed25519 signature over data itself (RFC 8080).
func verifyEd25519(key, data, sig []byte) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("ed25519 key has the wrong size")
	}
	if !ed25519.Verify(ed25519.PublicKey(key), data, sig) {
		return errors.New("ed25519 signature does not verify")
	}
	return nil
}

// verifyEd448 checks an Ed448 signature over data itself, with an empty
// context (RFC 8080).
func verifyEd448(key, data, sig []byte) error {
	if len(key) != ed448.PublicKeySize {
		return errors.New("ed448 key has the wrong size")
	}
	if !ed448.Verify(ed448.PublicKey(key), data, sig, "") {
		return errors.New("ed448 signature does not verify")
	}
	return nil
}

// verifyMLDSA checks a pure ML-DSA signature over data itself, with an empty
// context, under a key in its FIPS 204 encoding.
func verifyMLDSA(params mldsa.Parameters) func(key, data, sig []byte) error {
	return func(key, data, sig []byte) error {
		pub, err := mldsa.NewPublicKey(params, key)
		if err != nil {
			return fmt.Errorf("%s key: %w", params, err)
		}
		if err := mldsa.Verify(pub, data, sig, nil); err != nil {
			return fmt.Errorf("%s signature: %w", params, err)
		}
		return nil
	}
}

// sigBody returns a signature without the object identifier prefix that
// leads it under number 254, which must be the key's.
func sigBody(a *sigAlgorithm, sig []byte) ([]byte, error) {
	if a.oid == nil {
		return sig, nil
	}
	prefix := oidPrefix(a.oid)
	if !bytes.HasPrefix(sig, prefix) {
		return nil, fmt.Errorf("the signature is not led by the key's object identifier %s", a.oid)
	}
	return sig[len(prefix):], nil
}
