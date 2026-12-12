package anontoken

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
)

// SpentStore records spent token nonces. Spend must be atomic: of
// concurrent calls with one key, exactly one returns nil and the others
// ErrTokenSpent.
type SpentStore interface {
	Spend(ctx context.Context, key [sha256.Size]byte) error
}

// MemorySpentStore is a process-local SpentStore.
type MemorySpentStore struct {
	mu    sync.Mutex
	spent map[[sha256.Size]byte]struct{}
}

// NewMemorySpentStore returns an empty in-memory spent set.
func NewMemorySpentStore() *MemorySpentStore {
	return &MemorySpentStore{spent: make(map[[sha256.Size]byte]struct{})}
}

// Spend records key, or returns ErrTokenSpent if it is already recorded.
func (s *MemorySpentStore) Spend(ctx context.Context, key [sha256.Size]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.spent[key]; ok {
		return ErrTokenSpent
	}
	s.spent[key] = struct{}{}
	return nil
}

// Verifier redeems tokens of one issuer key. It holds only the public key
// and learns nothing of the issuance: a token carries the client's nonce,
// the challenge digest, the key ID and the unblinded signature, none of
// which the issuer saw.
type Verifier struct {
	pk    *rsa.PublicKey
	keyID [sha256.Size]byte
	spent SpentStore
}

// NewVerifier returns a verifier for the issuer's public key that records
// spent tokens in spent.
func NewVerifier(pk *rsa.PublicKey, spent SpentStore) (*Verifier, error) {
	id, err := TokenKeyID(pk)
	if err != nil {
		return nil, err
	}
	if spent == nil {
		return nil, errors.New("anontoken: verifier needs a spent store")
	}
	return &Verifier{pk: pk, keyID: id, spent: spent}, nil
}

// Redeem accepts a token once: it must be of type 0x0002, name this
// verifier's issuer key, carry the digest of ch and a valid authenticator.
// Only then is its nonce spent, so a refused token spends nothing; a token
// whose nonce is already spent is refused with ErrTokenSpent.
func (v *Verifier) Redeem(ctx context.Context, token []byte, ch Challenge) error {
	t, err := ParseToken(token)
	if err != nil {
		return err
	}
	if t.TokenType != TokenTypeBlindRSA {
		return fmt.Errorf("%w: 0x%04x", ErrTokenType, t.TokenType)
	}
	if t.TokenKeyID != v.keyID {
		return ErrKeyID
	}
	digest, err := ch.Digest()
	if err != nil {
		return err
	}
	if t.ChallengeDigest != digest {
		return ErrChallenge
	}
	if err := verifyAuthenticator(v.pk, t); err != nil {
		return err
	}
	return v.spent.Spend(ctx, t.Nonce)
}
