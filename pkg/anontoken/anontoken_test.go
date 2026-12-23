package anontoken

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"sync"
	"testing"
)

var (
	issuerKeyOnce sync.Once
	issuerKey     *rsa.PrivateKey
	otherKey      *rsa.PrivateKey
)

// testKeys generates the issuer keys at test time (no committed key
// material); 2048-bit generation is shared across the package's tests.
func testKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	issuerKeyOnce.Do(func() {
		var err error
		if issuerKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if otherKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return issuerKey, otherKey
}

func testChallenge() Challenge {
	return Challenge{
		TokenType:  TokenTypeBlindRSA,
		IssuerName: "issuer.example",
		OriginInfo: "origin.example",
	}
}

// issuance is everything the issuer sees and sends in one issuance.
type issuance struct {
	request  []byte
	response []byte
}

func issueToken(t *testing.T, iss *Issuer, ch Challenge) ([]byte, issuance) {
	t.Helper()
	cl, err := NewClient(iss.PublicKey())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	pending, req, err := cl.Request(rand.Reader, ch)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	resp, err := iss.Issue(req)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	tok, err := pending.Finalize(resp)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	return tok, issuance{request: bytes.Clone(req), response: bytes.Clone(resp)}
}

func newIssuer(t *testing.T) *Issuer {
	t.Helper()
	sk, _ := testKeys(t)
	iss, err := NewIssuer(sk)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	return iss
}

func newVerifier(t *testing.T, pk *rsa.PublicKey) *Verifier {
	t.Helper()
	v, err := NewVerifier(pk, NewMemorySpentStore())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func TestChallengeMarshal(t *testing.T) {
	ch := Challenge{TokenType: TokenTypeBlindRSA, IssuerName: "ab", OriginInfo: "c"}
	got, err := ch.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	// token_type(2) || issuer_name<1..2^16-1> || redemption_context<0..32> || origin_info<0..2^16-1>
	want := []byte{0x00, 0x02, 0x00, 0x02, 'a', 'b', 0x00, 0x00, 0x01, 'c'}
	if !bytes.Equal(got, want) {
		t.Fatalf("Marshal = %x, want %x", got, want)
	}

	ch.RedemptionContext = bytes.Repeat([]byte{7}, 32)
	got, err = ch.Marshal()
	if err != nil {
		t.Fatalf("Marshal with context: %v", err)
	}
	if got[6] != 32 || len(got) != len(want)+32 {
		t.Fatalf("redemption context not length-prefixed: %x", got)
	}

	for _, bad := range []Challenge{
		{TokenType: TokenTypeBlindRSA, IssuerName: ""},
		{TokenType: TokenTypeBlindRSA, IssuerName: "a", RedemptionContext: []byte{1}},
	} {
		if _, err := bad.Marshal(); !errors.Is(err, ErrMalformed) {
			t.Errorf("Marshal(%+v) err = %v, want ErrMalformed", bad, err)
		}
	}
}

func TestPublicKeyEncoding(t *testing.T) {
	sk, _ := testKeys(t)
	enc, err := MarshalPublicKey(&sk.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPublicKey: %v", err)
	}
	// RFC 9578 section 6.5: SubjectPublicKeyInfo with id-RSASSA-PSS and
	// parameters SHA-384, MGF1 with SHA-384, salt length 48.
	prefix, _ := hex.DecodeString("30820152303d06092a864886f70d01010a3030a00d300b0609608648016503040202" +
		"a11a301806092a864886f70d010108300b0609608648016503040202a2030201300382010f00")
	if len(enc) != 0x156 || !bytes.HasPrefix(enc, prefix) {
		t.Fatalf("encoding (%d bytes) = %x...", len(enc), enc[:min(len(enc), 80)])
	}
	id, err := TokenKeyID(&sk.PublicKey)
	if err != nil {
		t.Fatalf("TokenKeyID: %v", err)
	}
	if id != sha256.Sum256(enc) {
		t.Fatalf("TokenKeyID is not SHA-256 of the encoding")
	}
}

func TestKeySizeRefused(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewIssuer(small); !errors.Is(err, ErrKeySize) {
		t.Errorf("NewIssuer(1024) err = %v, want ErrKeySize", err)
	}
	if _, err := NewClient(&small.PublicKey); !errors.Is(err, ErrKeySize) {
		t.Errorf("NewClient(1024) err = %v, want ErrKeySize", err)
	}
	if _, err := NewVerifier(&small.PublicKey, NewMemorySpentStore()); !errors.Is(err, ErrKeySize) {
		t.Errorf("NewVerifier(1024) err = %v, want ErrKeySize", err)
	}
	sk, _ := testKeys(t)
	if _, err := NewVerifier(&sk.PublicKey, nil); err == nil {
		t.Errorf("NewVerifier with nil spent store accepted")
	}
}

func TestIssueAndRedeem(t *testing.T) {
	iss := newIssuer(t)
	ch := testChallenge()
	tok, _ := issueToken(t, iss, ch)
	if len(tok) != TokenSize {
		t.Fatalf("token is %d bytes, want %d", len(tok), TokenSize)
	}
	parsed, err := ParseToken(tok)
	if err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	if !bytes.Equal(parsed.Marshal(), tok) {
		t.Fatalf("ParseToken/Marshal does not round-trip")
	}
	v := newVerifier(t, iss.PublicKey())
	if err := v.Redeem(context.Background(), tok, ch); err != nil {
		t.Fatalf("Redeem: %v", err)
	}
}

func TestIssuerRefusesBadRequest(t *testing.T) {
	iss := newIssuer(t)
	cl, err := NewClient(iss.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	_, req, err := cl.Request(rand.Reader, testChallenge())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		mutate func([]byte) []byte
		want   error
	}{
		"short":        {func(b []byte) []byte { return b[:len(b)-1] }, ErrMalformed},
		"token type":   {func(b []byte) []byte { b[1] = 0x01; return b }, ErrTokenType},
		"key id":       {func(b []byte) []byte { b[2] ^= 0xff; return b }, ErrKeyID},
		"zero blinded": {func(b []byte) []byte { clear(b[3:]); return b }, ErrMalformed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := iss.Issue(tc.mutate(bytes.Clone(req))); !errors.Is(err, tc.want) {
				t.Fatalf("Issue err = %v, want %v", err, tc.want)
			}
		})
	}
	ch := testChallenge()
	ch.TokenType = 0x0001
	if _, _, err := cl.Request(rand.Reader, ch); !errors.Is(err, ErrTokenType) {
		t.Fatalf("Request with VOPRF challenge err = %v, want ErrTokenType", err)
	}
}

func TestRedeemRefusesInvalidToken(t *testing.T) {
	iss := newIssuer(t)
	ch := testChallenge()
	tok, _ := issueToken(t, iss, ch)
	_, other := testKeys(t)

	otherCh := ch
	otherCh.OriginInfo = "elsewhere.example"
	cases := map[string]struct {
		token  []byte
		ch     Challenge
		verKey *rsa.PublicKey
		want   error
	}{
		"truncated":     {tok[:len(tok)-1], ch, iss.PublicKey(), ErrMalformed},
		"token type":    {flip(tok, 1), ch, iss.PublicKey(), ErrTokenType},
		"nonce":         {flip(tok, 2), ch, iss.PublicKey(), ErrInvalidToken},
		"challenge":     {tok, otherCh, iss.PublicKey(), ErrChallenge},
		"key id":        {flip(tok, 2+32+32), ch, iss.PublicKey(), ErrKeyID},
		"authenticator": {flip(tok, len(tok)-1), ch, iss.PublicKey(), ErrInvalidToken},
		"other issuer":  {tok, ch, &other.PublicKey, ErrKeyID},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			v := newVerifier(t, tc.verKey)
			if err := v.Redeem(context.Background(), tc.token, tc.ch); !errors.Is(err, tc.want) {
				t.Fatalf("Redeem err = %v, want %v", err, tc.want)
			}
		})
	}
}

func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 0x01
	return c
}

// TestSpentTokenRefused is the row's second acceptance item: a spent token
// is refused, a forged token does not spend the nonce it carries, and of
// concurrent redemptions of one token exactly one succeeds.
func TestSpentTokenRefused(t *testing.T) {
	iss := newIssuer(t)
	ch := testChallenge()
	tok, _ := issueToken(t, iss, ch)
	v := newVerifier(t, iss.PublicKey())
	ctx := context.Background()

	// A forgery carrying the real token's nonce is refused and spends nothing.
	if err := v.Redeem(ctx, flip(tok, len(tok)-1), ch); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("forged Redeem err = %v, want ErrInvalidToken", err)
	}
	if err := v.Redeem(ctx, tok, ch); err != nil {
		t.Fatalf("first Redeem: %v", err)
	}
	if err := v.Redeem(ctx, tok, ch); !errors.Is(err, ErrTokenSpent) {
		t.Fatalf("second Redeem err = %v, want ErrTokenSpent", err)
	}

	tok2, _ := issueToken(t, iss, ch)
	const n = 16
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() { errs[i] = v.Redeem(ctx, tok2, ch) })
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, ErrTokenSpent):
			t.Fatalf("concurrent Redeem err = %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d concurrent redemptions succeeded, want 1", ok)
	}
}

// TestTokensFromTwoIssuancesIndistinguishable is the row's first acceptance
// item. Two clients obtain tokens for the same challenge from the same
// issuer; the verifier is given both tokens and both issuance transcripts
// (and, as the strongest verifier, the issuer's private key). It cannot
// tell which issuance produced which token:
//   - the fields of the token the verifier reads that are not random
//     (token type, challenge digest, token key ID) are equal;
//   - no token byte string appears in either transcript;
//   - every pairing of a token with a transcript is explained by exactly
//     one blinding factor, so the correct pairing and the swapped pairing
//     are equally consistent (RSA blind signatures are perfectly blind).
func TestTokensFromTwoIssuancesIndistinguishable(t *testing.T) {
	iss := newIssuer(t)
	ch := testChallenge()
	tokA, trA := issueToken(t, iss, ch)
	tokB, trB := issueToken(t, iss, ch)

	v := newVerifier(t, iss.PublicKey())
	for _, tok := range [][]byte{tokA, tokB} {
		if err := v.Redeem(context.Background(), tok, ch); err != nil {
			t.Fatalf("Redeem: %v", err)
		}
	}

	a, err := ParseToken(tokA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseToken(tokB)
	if err != nil {
		t.Fatal(err)
	}
	if a.TokenType != b.TokenType || a.ChallengeDigest != b.ChallengeDigest || a.TokenKeyID != b.TokenKeyID {
		t.Fatalf("tokens differ in a non-random field")
	}

	for _, tok := range []*Token{a, b} {
		for _, tr := range []issuance{trA, trB} {
			for _, part := range [][]byte{tok.Nonce[:], tok.Authenticator, tok.Nonce[:8], tok.Authenticator[:8]} {
				if bytes.Contains(tr.request, part) || bytes.Contains(tr.response, part) {
					t.Fatalf("a token value appears in an issuance transcript")
				}
			}
		}
	}

	pk := iss.PublicKey()
	e := big.NewInt(int64(pk.E))
	for _, tok := range []*Token{a, b} {
		for _, tr := range []issuance{trA, trB} {
			// The blinding factor that would link this token to this
			// issuance: r = blind_sig * authenticator^-1 mod N.
			s := new(big.Int).SetBytes(tok.Authenticator)
			sInv := new(big.Int).ModInverse(s, pk.N)
			if sInv == nil {
				t.Fatalf("authenticator is not a unit mod N")
			}
			blindSig := new(big.Int).SetBytes(tr.response)
			r := new(big.Int).Mul(blindSig, sInv)
			r.Mod(r, pk.N)
			if new(big.Int).GCD(nil, nil, r, pk.N).Cmp(big.NewInt(1)) != 0 {
				t.Fatalf("implied blinding factor is not a unit mod N")
			}
			// That factor maps the token's encoded message (authenticator^e)
			// onto the blinded request the issuer saw: the pairing is
			// consistent whichever issuance it names.
			em := new(big.Int).Exp(s, e, pk.N)
			re := new(big.Int).Exp(r, e, pk.N)
			blinded := em.Mul(em, re)
			blinded.Mod(blinded, pk.N)
			if blinded.Cmp(new(big.Int).SetBytes(tr.request[3:])) != 0 {
				t.Fatalf("pairing inconsistent: the verifier could link a token to its issuance")
			}
		}
	}
}

// RFC 9578 appendix A.2, the token type 0x0002 test vector with an empty
// redemption context and origin info: the issuer public key, the
// challenge and the token (no private key is needed to redeem).
const (
	rfc9578PKI = "30820152303d06092a864886f70d01010a3030a00d300b06096086480165" +
		"03040202a11a301806092a864886f70d010108300b0609608648016503040202a" +
		"2030201300382010f003082010a0282010100cb1aed6b6a95f5b1ce013a4cfcab" +
		"25b94b2e64a23034e4250a7eab43c0df3a8c12993af12b111908d4b471bec31d4" +
		"b6c9ad9cdda90612a2ee903523e6de5a224d6b02f09e5c374d0cfe01d8f529c50" +
		"0a78a2f67908fa682b5a2b430c81eaf1af72d7b5e794fc98a3139276879757ce4" +
		"53b526ef9bf6ceb99979b8423b90f4461a22af37aab0cf5733f7597abe44d31c7" +
		"32db68a181c6cbbe607d8c0e52e0655fd9996dc584eca0be87afbcd78a337d17b" +
		"1dba9e828bbd81e291317144e7ff89f55619709b096cbb9ea474cead264c2073f" +
		"e49740c01f00e109106066983d21e5f83f086e2e823c879cd43cef700d2a352a9" +
		"babd612d03cad02db134b7e225a5f0203010001"
	rfc9578Challenge = "0002000e6973737565722e6578616d706c65000000"
	// rfc9578Nonce is the vector's nonce.
	rfc9578Nonce = "494dae41fc7e300c2d09990afcd5d5e1fc95305337dc12f78942c45340bfe8e6"
	// rfc9578Sig is the vector's RSABSSA-SHA384-PSS-Deterministic
	// signature over the token input, in four 64-byte rows.
	rfc9578Sig = "" +
		"a55c83dc04292b5d92add1a87b37e54f22f61c58840586f390c50b2318244233" +
		"78ddcf50e69dc817d45bfad06c7f2a0ac35d2acd7f26b0bc9954c192b0a0ef28" +
		"a2a5650e390098dd3cb1166a7cb1716d3dd2d19dc5ca3b1ea6206359de0002d8" +
		"2bc4fa7e69fb07214b06addcbd2203d1e17f57fc580bcc5a13e0ac15cf942182" +
		"cc2b5d6eaa737a712704114e357e2ec2f10047463ded02a1a0766dc346dd7212" +
		"b9711e03ac95eb258ac1164104dc9a0d3e738ae742ab5ed8c5139fc07145a788" +
		"b9f891741ee68f0a66782b7b84a9bb4cb4b3d1b26b67106f397b35b641d882d7" +
		"b0185168946de898ef72349a44a47dbdd6d46e9ba9ba543d5701b65c63d645c2"
	// rfc9578TruncatedKeyID is byte 2 of the vector's token_request.
	rfc9578TruncatedKeyID = 0x08
)

// TestRFC9578Vector redeems the RFC's token: the key re-encodes byte for
// byte, the challenge encodes to the RFC's bytes, the truncated key ID
// matches the RFC's token request, and the verifier accepts the token once.
func TestRFC9578Vector(t *testing.T) {
	pkI, _ := hex.DecodeString(rfc9578PKI)
	var spki subjectPublicKeyInfo
	if rest, err := asn1.Unmarshal(pkI, &spki); err != nil || len(rest) != 0 {
		t.Fatalf("unmarshal pkI: %v", err)
	}
	pk, err := x509.ParsePKCS1PublicKey(spki.PublicKey.Bytes)
	if err != nil {
		t.Fatalf("parse RSA key: %v", err)
	}
	enc, err := MarshalPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc, pkI) {
		t.Fatalf("MarshalPublicKey does not reproduce the RFC's pkI")
	}
	id, err := TokenKeyID(pk)
	if err != nil {
		t.Fatal(err)
	}
	if id[len(id)-1] != rfc9578TruncatedKeyID {
		t.Fatalf("truncated key ID = %#x, want %#x", id[len(id)-1], rfc9578TruncatedKeyID)
	}

	ch := Challenge{TokenType: TokenTypeBlindRSA, IssuerName: "issuer.example"}
	gotCh, err := ch.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(gotCh) != rfc9578Challenge {
		t.Fatalf("challenge = %x, want %s", gotCh, rfc9578Challenge)
	}

	// Assemble the vector's token from its parts: the challenge digest and
	// token key ID are derived here, so the redemption also proves they
	// match what the RFC's issuer signed.
	rt := Token{TokenType: TokenTypeBlindRSA, ChallengeDigest: sha256.Sum256(gotCh), TokenKeyID: id}
	nonce, _ := hex.DecodeString(rfc9578Nonce)
	copy(rt.Nonce[:], nonce)
	rt.Authenticator, _ = hex.DecodeString(rfc9578Sig)
	tok := rt.Marshal()
	if len(tok) != TokenSize {
		t.Fatalf("token is %d bytes, want %d", len(tok), TokenSize)
	}
	v, err := NewVerifier(pk, NewMemorySpentStore())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Redeem(context.Background(), tok, ch); err != nil {
		t.Fatalf("Redeem RFC token: %v", err)
	}
	if err := v.Redeem(context.Background(), tok, ch); !errors.Is(err, ErrTokenSpent) {
		t.Fatalf("second Redeem err = %v, want ErrTokenSpent", err)
	}
}
