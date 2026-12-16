package anontoken

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

// variant is the RSA blind signature variant token type 0x0002 uses.
const variant = blindrsa.SHA384PSSDeterministic

// Issuer signs blinded token requests with the issuer's private key. It
// sees only the blinded message, never the token.
type Issuer struct {
	signer blindrsa.Signer
	pk     *rsa.PublicKey
	keyID  [sha256.Size]byte
}

// NewIssuer returns an issuer for a 2048-bit RSA key. It is refused under
// FIPS 140 mode.
func NewIssuer(sk *rsa.PrivateKey) (*Issuer, error) {
	if err := refuseFIPS(); err != nil {
		return nil, err
	}
	if sk == nil {
		return nil, ErrKeySize
	}
	id, err := TokenKeyID(&sk.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Issuer{signer: blindrsa.NewSigner(sk), pk: &sk.PublicKey, keyID: id}, nil
}

// PublicKey is the key clients blind to and verifiers check against.
func (i *Issuer) PublicKey() *rsa.PublicKey { return i.pk }

// Issue answers a TokenRequest with a TokenResponse, the blind signature.
// It refuses a request of another token type or for another key.
func (i *Issuer) Issue(tokenRequest []byte) ([]byte, error) {
	if len(tokenRequest) != TokenRequestSize {
		return nil, fmt.Errorf("%w: token request is %d bytes, want %d", ErrMalformed, len(tokenRequest), TokenRequestSize)
	}
	if t := binary.BigEndian.Uint16(tokenRequest); t != TokenTypeBlindRSA {
		return nil, fmt.Errorf("%w: 0x%04x", ErrTokenType, t)
	}
	if tokenRequest[2] != i.keyID[sha256.Size-1] {
		return nil, ErrKeyID
	}
	blinded := tokenRequest[3:]
	if m := new(big.Int).SetBytes(blinded); m.Sign() == 0 || m.Cmp(i.pk.N) >= 0 {
		return nil, fmt.Errorf("%w: blinded message outside [1, N)", ErrMalformed)
	}
	sig, err := i.signer.BlindSign(blinded)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return sig, nil
}

// Client requests tokens from one issuer key.
type Client struct {
	client blindrsa.Client
	pk     *rsa.PublicKey
	keyID  [sha256.Size]byte
}

// NewClient returns a client for the issuer's 2048-bit RSA public key. It
// is refused under FIPS 140 mode.
func NewClient(pk *rsa.PublicKey) (*Client, error) {
	if err := refuseFIPS(); err != nil {
		return nil, err
	}
	id, err := TokenKeyID(pk)
	if err != nil {
		return nil, err
	}
	c, err := blindrsa.NewClient(variant, pk)
	if err != nil {
		return nil, err
	}
	return &Client{client: c, pk: pk, keyID: id}, nil
}

// Pending is one issuance in flight: the client's blinding state and the
// token it will finalize.
type Pending struct {
	client *Client
	state  blindrsa.State
	token  Token
}

// Request starts an issuance for the challenge: it draws a fresh nonce,
// blinds the token input and returns the TokenRequest to send the issuer.
func (c *Client) Request(random io.Reader, ch Challenge) (*Pending, []byte, error) {
	if ch.TokenType != TokenTypeBlindRSA {
		return nil, nil, fmt.Errorf("%w: 0x%04x", ErrTokenType, ch.TokenType)
	}
	digest, err := ch.Digest()
	if err != nil {
		return nil, nil, err
	}
	p := &Pending{client: c, token: Token{TokenType: TokenTypeBlindRSA, ChallengeDigest: digest, TokenKeyID: c.keyID}}
	if _, err := io.ReadFull(random, p.token.Nonce[:]); err != nil {
		return nil, nil, fmt.Errorf("anontoken: nonce: %w", err)
	}
	prepared, err := c.client.Prepare(random, p.token.input())
	if err != nil {
		return nil, nil, err
	}
	blinded, state, err := c.client.Blind(random, prepared)
	if err != nil {
		return nil, nil, err
	}
	p.state = state
	req := make([]byte, 0, TokenRequestSize)
	req = binary.BigEndian.AppendUint16(req, TokenTypeBlindRSA)
	req = append(req, c.keyID[sha256.Size-1])
	req = append(req, blinded...)
	return p, req, nil
}

// Finalize unblinds the issuer's TokenResponse into a token and checks it
// verifies under the issuer key.
func (p *Pending) Finalize(tokenResponse []byte) ([]byte, error) {
	if len(tokenResponse) != TokenResponseSize {
		return nil, fmt.Errorf("%w: token response is %d bytes, want %d", ErrMalformed, len(tokenResponse), TokenResponseSize)
	}
	sig, err := p.client.client.Finalize(p.state, tokenResponse)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	tok := p.token
	tok.Authenticator = sig
	if err := verifyAuthenticator(p.client.pk, &tok); err != nil {
		return nil, err
	}
	return tok.Marshal(), nil
}

// verifyAuthenticator checks the token's RSASSA-PSS signature (SHA-384,
// MGF1 with SHA-384, 48-byte salt) over its token input, with the
// standard library.
func verifyAuthenticator(pk *rsa.PublicKey, t *Token) error {
	h := sha512.Sum384(t.input())
	if err := rsa.VerifyPSS(pk, crypto.SHA384, h[:], t.Authenticator, &rsa.PSSOptions{SaltLength: SaltSize, Hash: crypto.SHA384}); err != nil {
		return ErrInvalidToken
	}
	return nil
}
