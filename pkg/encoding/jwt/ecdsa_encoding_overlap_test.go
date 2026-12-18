// Copyright (c) 2026 Automate The Things, LLC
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

package jwt

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
)

// keyVerifying returns a P-256 public key under which (r, s) is a valid
// signature of digest, or nil when r is not the x coordinate of a curve
// point. Its private key is unknown; it exists so a test can fix the bytes
// of a signature, which no signer lets a caller choose.
//
// For R with x(R) = r, verification computes u1*G + u2*Q with u1 = e/s and
// u2 = r/s, so Q = (R - u1*G) / u2 makes it yield R.
func keyVerifying(r, s *big.Int, digest []byte) *ecdsa.PublicKey {
	c := elliptic.P256()
	p := c.Params()
	// y^2 = x^3 - 3x + b (mod p)
	rhs := new(big.Int).Exp(r, big.NewInt(3), p.P)
	rhs.Sub(rhs, new(big.Int).Mul(big.NewInt(3), r))
	rhs.Add(rhs, p.B)
	rhs.Mod(rhs, p.P)
	y := new(big.Int).ModSqrt(rhs, p.P)
	if y == nil {
		return nil
	}
	n := p.N
	e := new(big.Int).SetBytes(digest)
	w := new(big.Int).ModInverse(s, n)
	u1 := new(big.Int).Mod(new(big.Int).Mul(e, w), n)
	u2 := new(big.Int).Mod(new(big.Int).Mul(r, w), n)
	u2inv := new(big.Int).ModInverse(u2, n)
	a := u2inv
	b := new(big.Int).Mod(new(big.Int).Mul(u2inv, new(big.Int).Sub(n, u1)), n)
	ax, ay := c.ScalarMult(r, y, a.Bytes()) //nolint:staticcheck // the test builds a key for chosen signature bytes; crypto/ecdh has no point addition.
	bx, by := c.ScalarBaseMult(b.Bytes())   //nolint:staticcheck // as above.
	qx, qy := c.Add(ax, ay, bx, by)         //nolint:staticcheck // as above.
	size := (c.Params().BitSize + 7) / 8
	point := make([]byte, 1+2*size)
	point[0] = 4
	qx.FillBytes(point[1 : 1+size])
	qy.FillBytes(point[1+size:])
	pub, err := ecdsa.ParseUncompressedPublicKey(c, point)
	if err != nil {
		return nil
	}
	if !ecdsa.Verify(pub, digest, r, s) {
		return nil
	}
	return pub
}

// overlapKey fixes r's leading bytes to prefix and varies its last byte
// until r is the x coordinate of a point, returning the key (r, s) verifies
// under. The search is deterministic.
func overlapKey(t *testing.T, prefix []byte, s *big.Int, digest []byte) (*big.Int, *ecdsa.PublicKey) {
	t.Helper()
	rb := make([]byte, 32)
	copy(rb, prefix)
	for i := len(prefix); i < 31; i++ {
		rb[i] = 0x42
	}
	for tail := range 256 {
		rb[31] = byte(tail)
		r := new(big.Int).SetBytes(rb)
		if pub := keyVerifying(r, s, digest); pub != nil {
			return r, pub
		}
	}
	t.Fatal("no r with the prefix is an x coordinate")
	return nil, nil
}

// A raw r||s signature whose 64 bytes also parse as a DER
// ECDSA-Sig-Value: 30 3e | 02 1d <29 bytes> | 02 1d <29 bytes>.
func rawThatParsesAsDER(t *testing.T) ([]byte, []byte, *ecdsa.PublicKey) {
	t.Helper()
	digest := sha256.Sum256([]byte("overlap"))
	sb := bytes.Repeat([]byte{0x42}, 32)
	sb[0], sb[1], sb[2], sb[3] = 0x55, 0x02, 0x1d, 0x01
	s := new(big.Int).SetBytes(sb)
	r, pub := overlapKey(t, []byte{0x30, 0x3e, 0x02, 0x1d, 0x01}, s, digest[:])
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	var parsed struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(raw, &parsed); err != nil || len(rest) != 0 {
		t.Fatalf("fixture does not parse as DER: %v, %d bytes left", err, len(rest))
	}
	return raw, digest[:], pub
}

// A DER signature that is exactly two P-256 widths long:
// 30 3e | 02 21 00 <32 bytes> | 02 19 <25 bytes>.
func derOfRawLength(t *testing.T) ([]byte, []byte, *ecdsa.PublicKey) {
	t.Helper()
	digest := sha256.Sum256([]byte("overlap"))
	sb := bytes.Repeat([]byte{0x42}, 25)
	sb[0] = 0x01
	s := new(big.Int).SetBytes(sb)
	r, pub := overlapKey(t, []byte{0x80}, s, digest[:])
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatal(err)
	}
	if len(der) != 64 {
		t.Fatalf("fixture DER is %d bytes, want 64", len(der))
	}
	return der, digest[:], pub
}

// A raw signature that also parses as DER is passed through as is: the
// encoding is the one that verifies against the digest and key, not the
// first that parses.
func TestECDSASignatureForDigest_RawThatParsesAsDER(t *testing.T) {
	raw, digest, pub := rawThatParsesAsDER(t)
	got, err := ECDSASignatureForDigest(raw, pub, digest)
	if err != nil {
		t.Fatalf("ECDSASignatureForDigest: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("raw signature altered:\n got %x\nwant %x", got, raw)
	}
	if !verifyECDSAP1363(pub, digest, got) {
		t.Fatal("result does not verify")
	}
}

// A DER signature as long as a raw one is decoded, as only that reading
// verifies.
func TestECDSASignatureForDigest_DEROfRawLength(t *testing.T) {
	der, digest, pub := derOfRawLength(t)
	got, err := ECDSASignatureForDigest(der, pub, digest)
	if err != nil {
		t.Fatalf("ECDSASignatureForDigest: %v", err)
	}
	if bytes.Equal(got, der) {
		t.Fatal("DER signature passed through as raw")
	}
	if !verifyECDSAP1363(pub, digest, got) {
		t.Fatal("result does not verify")
	}
}

// A signature that verifies under neither reading is refused.
func TestECDSASignatureForDigest_UnverifiedRefused(t *testing.T) {
	raw, digest, pub := rawThatParsesAsDER(t)
	other := sha256.Sum256([]byte("another message"))
	if _, err := ECDSASignatureForDigest(raw, pub, other[:]); !errors.Is(err, ErrECDSASignatureUnverified) {
		t.Fatalf("err %v, want ErrECDSASignatureUnverified", err)
	}
	if _, err := ECDSASignatureForDigest(raw, pub, digest); err != nil {
		t.Fatalf("the matching digest: %v", err)
	}
}

// Without the digest, input that is both valid DER and raw length cannot be
// told apart, so the digest-less conversion refuses it instead of guessing.
func TestECDSASignatureToP1363_AmbiguousRefused(t *testing.T) {
	for name, fixture := range map[string]func(*testing.T) ([]byte, []byte, *ecdsa.PublicKey){
		"raw parsing as DER": rawThatParsesAsDER,
		"DER of raw length":  derOfRawLength,
	} {
		t.Run(name, func(t *testing.T) {
			sig, _, pub := fixture(t)
			if _, err := ECDSASignatureToP1363(sig, pub); !errors.Is(err, ErrAmbiguousECDSASignature) {
				t.Fatalf("err %v, want ErrAmbiguousECDSASignature", err)
			}
		})
	}
}


// A DER ECDSA-Sig-Value carrying a field after s is not the encoding RFC
// 3279 defines: it is refused, though r and s verify.
func TestECDSASignature_DERWithExtraFieldRefused(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("extra field"))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	extra, err := asn1.Marshal(struct{ R, S, X *big.Int }{r, s, big.NewInt(1)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ECDSASignatureForDigest(extra, &priv.PublicKey, digest[:]); !errors.Is(err, ErrMalformedECDSASignature) {
		t.Fatalf("ECDSASignatureForDigest: err %v, want ErrMalformedECDSASignature", err)
	}
	if _, err := ECDSASignatureToP1363(extra, &priv.PublicKey); !errors.Is(err, ErrMalformedECDSASignature) {
		t.Fatalf("ECDSASignatureToP1363: err %v, want ErrMalformedECDSASignature", err)
	}
	plain, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ECDSASignatureForDigest(plain, &priv.PublicKey, digest[:]); err != nil {
		t.Fatalf("the same r and s without the extra field: %v", err)
	}
}
