package anontoken

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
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
