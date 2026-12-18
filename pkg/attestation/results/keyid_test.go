// Copyright (c) 2026 Jeremy Hahn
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

package results

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jeremyhahn/go-xkms/pkg/encoding/jwk"
)

// rotatingKey is a crypto.Signer that, like xkms.SystemKeySigner, signs
// with and publishes the key's current version, which rotate replaces.
type rotatingKey struct {
	mu  sync.Mutex
	cur *ecdsa.PrivateKey
	// rotateOnSign, when set, rotates the key inside the next Sign, after
	// the issuer has read the public key: the race between Public and Sign.
	rotateOnSign bool
	// signErr, when set, is returned by every Sign: a key the store
	// refuses to sign with, such as a disabled key.
	signErr error
}

func newRotatingKey(t *testing.T) *rotatingKey {
	t.Helper()
	k := &rotatingKey{}
	k.rotate(t)
	return k
}

// rotate makes a fresh key the current version and returns the previous
// version's public key (nil on the first call).
func (k *rotatingKey) rotate(t *testing.T) crypto.PublicKey {
	t.Helper()
	next, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	var prev crypto.PublicKey
	if k.cur != nil {
		prev = k.cur.Public()
	}
	k.cur = next
	return prev
}

func (k *rotatingKey) Public() crypto.PublicKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.cur.Public()
}

func (k *rotatingKey) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.signErr != nil {
		return nil, k.signErr
	}
	if k.rotateOnSign {
		k.rotateOnSign = false
		next, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		k.cur = next
	}
	return k.cur.Sign(r, digest, opts)
}

// tokenKeyID returns the "kid" protected header of a signed result.
func tokenKeyID(t *testing.T, token string) string {
	t.Helper()
	obj, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	return obj.Signatures[0].Protected.KeyID
}

func mustKeyID(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	kid, err := KeyID(pub)
	if err != nil {
		t.Fatal(err)
	}
	return kid
}

// TestIssuer_RotationKeepsResultsVerifiable (#2909): the results key
// rotates between two results; each result names its signing version in
// its kid header, and both verify through VerifyWithKeys with the public
// keys of both versions, and through Verify with each version's own key.
func TestIssuer_RotationKeepsResultsVerifiable(t *testing.T) {
	key := newRotatingKey(t)
	iss, err := NewIssuer("xkms-verifier", key, es256, WithIssuerClock(func() time.Time { return fixedAt }))
	if err != nil {
		t.Fatal(err)
	}
	before, err := iss.IssueResults("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	oldPub := key.rotate(t)
	newPub := key.Public()
	after, err := iss.IssueResults("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}

	if got, want := tokenKeyID(t, before[0]), mustKeyID(t, oldPub); got != want {
		t.Fatalf("kid before rotation = %q, want %q", got, want)
	}
	if got, want := tokenKeyID(t, after[0]), mustKeyID(t, newPub); got != want {
		t.Fatalf("kid after rotation = %q, want %q", got, want)
	}

	at := fixedAt.Add(time.Minute)
	keys := []crypto.PublicKey{oldPub, newPub}
	for name, tokens := range map[string][]string{"before": before, "after": after} {
		for _, token := range tokens {
			if _, err := VerifyWithKeys(token, keys, es256, at); err != nil {
				t.Fatalf("VerifyWithKeys %s rotation: %v", name, err)
			}
		}
	}
	if _, err := Verify(before[0], oldPub, es256, at); err != nil {
		t.Fatalf("Verify before rotation with the old key: %v", err)
	}
	if _, err := Verify(after[0], newPub, es256, at); err != nil {
		t.Fatalf("Verify after rotation with the new key: %v", err)
	}
	// The old key alone does not verify a result of the new version: the
	// relying party needs the kid to pick the new key.
	if _, err := Verify(after[0], oldPub, es256, at); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("Verify new result with the old key = %v, want ErrInvalidResult", err)
	}
	_, err = VerifyWithKeys(after[0], []crypto.PublicKey{oldPub}, es256, at)
	if !errors.Is(err, ErrInvalidResult) || !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("VerifyWithKeys without the new key = %v, want ErrUnknownKey", err)
	}
}

// TestIssuer_RotationBetweenPublicAndSign: a rotation between reading the
// public key and signing never yields a result whose kid names another key
// than the one that signed it.
func TestIssuer_RotationBetweenPublicAndSign(t *testing.T) {
	key := newRotatingKey(t)
	iss, err := NewIssuer("xkms-verifier", key, es256, WithIssuerClock(func() time.Time { return fixedAt }))
	if err != nil {
		t.Fatal(err)
	}
	key.rotateOnSign = true
	tokens, err := iss.IssueResults("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()
	for _, token := range tokens {
		if got, want := tokenKeyID(t, token), mustKeyID(t, pub); got != want {
			t.Fatalf("kid = %q, want the signing version's %q", got, want)
		}
		if _, err := VerifyWithKeys(token, []crypto.PublicKey{pub}, es256, fixedAt.Add(time.Minute)); err != nil {
			t.Fatalf("VerifyWithKeys: %v", err)
		}
	}
}

// TestNewIssuer_DisabledKeyFailsClosed (#2910): a results key the store
// refuses to sign with before the issuer is built (disabled, revoked)
// stops the build with an error naming the cause; no issuer is returned.
func TestNewIssuer_DisabledKeyFailsClosed(t *testing.T) {
	disabled := errors.New("key is disabled")
	key := newRotatingKey(t)
	key.signErr = disabled
	iss, err := NewIssuer("xkms-verifier", key, es256)
	if iss != nil || !errors.Is(err, ErrInvalidIssuer) || !errors.Is(err, disabled) {
		t.Fatalf("NewIssuer(disabled key) = %v, %v; want ErrInvalidIssuer wrapping the key's refusal", iss, err)
	}
}

// TestVerifyWithKeys_TokenWithoutKeyID: a result signed before results
// carried a kid verifies with whichever trusted key signed it.
func TestVerifyWithKeys_TokenWithoutKeyID(t *testing.T) {
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := NewIssuer("xkms-verifier", signing, es256, WithIssuerClock(func() time.Time { return fixedAt }))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := iss.Results("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(rs[0])
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signing},
		(&jose.SignerOptions{}).WithType(MediaType))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	at := fixedAt.Add(time.Minute)
	if _, err := VerifyWithKeys(token, []crypto.PublicKey{other.Public(), signing.Public()}, es256, at); err != nil {
		t.Fatalf("VerifyWithKeys(no kid) = %v", err)
	}
	if _, err := VerifyWithKeys(token, []crypto.PublicKey{other.Public()}, es256, at); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("VerifyWithKeys(no kid, wrong key) = %v, want ErrInvalidResult", err)
	}
}

// signResultWithKID signs a valid result with signing and, when kid is
// not nil, puts *kid (which may name another key or be empty) in its
// protected "kid" header.
func signResultWithKID(t *testing.T, signing *ecdsa.PrivateKey, kid *string) string {
	t.Helper()
	iss, err := NewIssuer("xkms-verifier", signing, es256, WithIssuerClock(func() time.Time { return fixedAt }))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := iss.Results("acme", tpmAppraisal())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(rs[0])
	if err != nil {
		t.Fatal(err)
	}
	opts := (&jose.SignerOptions{}).WithType(MediaType)
	if kid != nil {
		opts = opts.WithHeader(headerKeyID, *kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signing}, opts)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func newP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestVerifyWithKeys_EmptyKeyIDRejected(t *testing.T) {
	signing, other := newP256(t), newP256(t)
	keys := []crypto.PublicKey{other.Public(), signing.Public()}
	at := fixedAt.Add(time.Minute)

	empty := ""
	token := signResultWithKID(t, signing, &empty)
	if present, err := hasProtectedKeyID(token); err != nil || !present {
		t.Fatalf("hasProtectedKeyID(empty kid) = %v, %v, want true", present, err)
	}
	_, err := VerifyWithKeys(token, keys, es256, at)
	if !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("VerifyWithKeys(empty kid) = %v, want ErrInvalidResult", err)
	}

	// The same result without the header is the legacy, absent-kid case:
	// it is checked against each trusted key and verifies.
	absent := signResultWithKID(t, signing, nil)
	if present, err := hasProtectedKeyID(absent); err != nil || present {
		t.Fatalf("hasProtectedKeyID(no kid) = %v, %v, want false", present, err)
	}
	if _, err := VerifyWithKeys(absent, keys, es256, at); err != nil {
		t.Fatalf("VerifyWithKeys(absent kid) = %v", err)
	}
}

func TestVerifyWithKeys_KeyIDOfAnotherTrustedKey(t *testing.T) {
	signing, other := newP256(t), newP256(t)
	otherID := mustKeyID(t, other.Public())
	token := signResultWithKID(t, signing, &otherID)
	keys := []crypto.PublicKey{signing.Public(), other.Public()}
	_, err := VerifyWithKeys(token, keys, es256, fixedAt.Add(time.Minute))
	if !errors.Is(err, ErrInvalidResult) || errors.Is(err, ErrUnknownKey) {
		t.Fatalf("VerifyWithKeys(kid of the other trusted key) = %v, want ErrInvalidResult", err)
	}
}

// unmarshalableKey is a public key x509 cannot encode as SPKI.
type unmarshalableKey struct{}

func TestVerifyWithKeys_KeyIDDerivationErrorReported(t *testing.T) {
	signing, other := newP256(t), newP256(t)
	kid := mustKeyID(t, signing.Public())
	token := signResultWithKID(t, signing, &kid)
	at := fixedAt.Add(time.Minute)

	// The error KeyID gives for the key: the verifier must report it,
	// its cause included, not a bare sentinel or the unknown-key error.
	_, wantErr := KeyID(unmarshalableKey{})
	if wantErr == nil {
		t.Fatal("KeyID(unmarshalableKey) = nil error, want an encoding error")
	}
	_, err := VerifyWithKeys(token, []crypto.PublicKey{unmarshalableKey{}, other.Public()}, es256, at)
	if err == nil || errors.Is(err, ErrUnknownKey) || !errors.Is(err, ErrInvalidIssuer) {
		t.Fatalf("VerifyWithKeys(underivable key, no match) = %v, want the KeyID error, not ErrUnknownKey", err)
	}
	// The cause is checked by type, not by its text: a verifier that
	// kept the message but dropped the wrapped error must fail here.
	var want *jwk.KeyIDError
	if !errors.As(wantErr, &want) {
		t.Fatalf("KeyID(unmarshalableKey) = %v, want a wrapped *jwk.KeyIDError", wantErr)
	}
	var got *jwk.KeyIDError
	if !errors.As(err, &got) {
		t.Fatalf("VerifyWithKeys(underivable key, no match) = %v, want it to wrap the KeyID error's *jwk.KeyIDError", err)
	}
	if got.KeyType != want.KeyType || got.Err == nil {
		t.Fatalf("VerifyWithKeys(underivable key, no match) cause = %+v, want key type %q with its encoding error", got, want.KeyType)
	}
	// A matching key still verifies beside one whose id cannot be derived.
	if _, err := VerifyWithKeys(token, []crypto.PublicKey{unmarshalableKey{}, signing.Public()}, es256, at); err != nil {
		t.Fatalf("VerifyWithKeys(underivable key, match) = %v", err)
	}
}
