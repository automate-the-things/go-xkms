// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package dispersal

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// infoLabel opens the HPKE info of every wrap, versioning the format.
const infoLabel = "go-xkms dispersal-key-provider v1"

// purpose separates object keys from block-key seeds in the HPKE info.
type purpose byte

const (
	purposeObjectKey purpose = 1
	purposeBlockSeed purpose = 2
)

// Config configures a Provider.
type Config struct {
	// Suite is the crypto-agility suite wrapping uses, for example
	// "DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM".
	Suite string

	// RequireHybrid is the policy that the suite be hybrid (a classical
	// and an ML-KEM KEM).
	RequireHybrid bool

	// ManifestKey is the manifest key in its hardware backend; its KEM must
	// be the suite's.
	ManifestKey ManifestKey
}

// Provider wraps the object keys and block-key seeds of dispersed objects
// under one manifest key. It is safe for concurrent use.
type Provider struct {
	suite cryptoagility.Suite
	hpke  hpkeSuite
	pub   hpke.PublicKey
	key   ManifestKey

	// mu guards shredded, inflight and idle. Every wrap and unwrap counts
	// itself in flight while it runs; Shred marks the provider shredded
	// first, so none starts after it, then waits for idle under its
	// context before it destroys the key.
	mu       sync.Mutex
	shredded bool
	inflight int
	idle     chan struct{}

	// destroyMu serialises the destroy and guards destroyed.
	destroyMu sync.Mutex
	destroyed bool
}

// New returns the provider cfg configures. It refuses a suite HPKE cannot
// run, a non-hybrid suite when policy requires one, a manifest key of
// another KEM and a manifest key whose private half can be exported.
// New returns the provider cfg configures. It refuses a suite HPKE cannot
// run, a non-hybrid suite when policy requires one, a manifest key of
// another KEM, a manifest key whose private half is in process memory, a
// classical key already serving as the half of a hybrid key, and a manifest
// key whose public half does not open through its private half: New wraps a
// random secret to the public key and opens it through the backend, so no
// object is ever wrapped to a key the backend cannot open.
func New(ctx context.Context, cfg Config) (*Provider, error) {
	if cfg.ManifestKey == nil {
		return nil, ErrNoManifestKey
	}
	suite, err := cryptoagility.ParseSuite(cfg.Suite)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedSuite, err)
	}
	if cfg.RequireHybrid && !suite.Hybrid() {
		return nil, fmt.Errorf("%w: %q", ErrHybridRequired, suite)
	}
	hs, err := newHPKESuite(suite)
	if err != nil {
		return nil, err
	}
	priv, err := cfg.ManifestKey.PrivateKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("dispersal: open manifest key: %w", err)
	}
	if b, err := priv.Bytes(); err == nil {
		clear(b)
		return nil, ErrManifestKeyExportable
	}
	if priv.KEM().ID() != hs.kem.ID() {
		return nil, fmt.Errorf("%w: key KEM 0x%04x, suite %q", ErrSuiteMismatch, priv.KEM().ID(), suite)
	}
	pub := priv.PublicKey()
	if err := selfTest(pub, priv, hs); err != nil {
		return nil, err
	}
	if bk, ok := cfg.ManifestKey.(*BackendManifestKey); ok {
		if err := bk.claim(roleClassical); err != nil {
			return nil, err
		}
	}
	return &Provider{suite: suite, hpke: hs, pub: pub, key: cfg.ManifestKey}, nil
}

// selfTest wraps a random secret to pub and opens it through priv; it
// refuses a key pair that does not round-trip (a public half that is not
// the backend key's, or an ML-KEM encapsulator of another key).
func selfTest(pub hpke.PublicKey, priv hpke.PrivateKey, hs hpkeSuite) error {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return fmt.Errorf("dispersal: manifest key self-test: %w", err)
	}
	info := []byte(infoLabel + " self-test")
	ct, err := hpke.Seal(pub, hs.kdf, hs.aead, info, secret)
	if err != nil {
		return fmt.Errorf("dispersal: manifest key self-test: wrap: %w", err)
	}
	pt, err := hpke.Open(priv, hs.kdf, hs.aead, info, ct)
	if err != nil {
		return fmt.Errorf("%w: self-test wrap does not open: %w", ErrManifestKeyMismatch, err)
	}
	defer clear(pt)
	if !bytes.Equal(pt, secret) {
		return fmt.Errorf("%w: self-test wrap opens to another secret", ErrManifestKeyMismatch)
	}
	return nil
}

// Suite returns the suite wrapping uses.
func (p *Provider) Suite() cryptoagility.Suite { return p.suite }

// WrapObjectKey wraps the object key of objectID under the manifest key.
func (p *Provider) WrapObjectKey(objectID string, key []byte) ([]byte, error) {
	return p.wrap(p.info(purposeObjectKey, objectID, 0), objectID, key)
}

// UnwrapObjectKey opens the object key of objectID.
func (p *Provider) UnwrapObjectKey(ctx context.Context, objectID string, wrapped []byte) ([]byte, error) {
	return p.unwrap(ctx, p.info(purposeObjectKey, objectID, 0), objectID, wrapped)
}

// WrapBlockSeed wraps the block-key seed of block of objectID under the
// manifest key.
func (p *Provider) WrapBlockSeed(objectID string, block uint64, seed []byte) ([]byte, error) {
	return p.wrap(p.info(purposeBlockSeed, objectID, block), objectID, seed)
}

// UnwrapBlockSeed opens the block-key seed of block of objectID.
func (p *Provider) UnwrapBlockSeed(ctx context.Context, objectID string, block uint64, wrapped []byte) ([]byte, error) {
	return p.unwrap(ctx, p.info(purposeBlockSeed, objectID, block), objectID, wrapped)
}

// Shred crypto-shreds every object under the manifest key: it destroys the
// key in its backend. The provider refuses every operation from the call
// on, even when the backend fails to destroy the key; Shred then returns
// that failure and a later Shred tries again.
// Shred crypto-shreds every object under the manifest key: it destroys the
// key in its backend. The provider refuses every operation from the call
// on, even when the backend fails to destroy the key or ctx ends first.
// Shred waits for the wraps and unwraps already in flight, under ctx: when
// ctx ends first it returns ErrShredInterrupted without destroying the key.
// On a failure a later Shred tries again.
func (p *Provider) Shred(ctx context.Context) error {
	p.mu.Lock()
	p.shredded = true
	var idle chan struct{}
	if p.inflight > 0 {
		if p.idle == nil {
			p.idle = make(chan struct{})
		}
		idle = p.idle
	}
	p.mu.Unlock()
	if idle != nil {
		select {
		case <-idle:
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", ErrShredInterrupted, context.Cause(ctx))
		}
	}

	p.destroyMu.Lock()
	defer p.destroyMu.Unlock()
	if p.destroyed {
		return nil
	}
	if err := p.key.Destroy(ctx); err != nil {
		return fmt.Errorf("dispersal: shred: %w", err)
	}
	p.destroyed = true
	return nil
}

// begin counts an operation in flight; it refuses once the provider is
// shredded. Every successful begin is paired with one end.
func (p *Provider) begin() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.shredded {
		return ErrShredded
	}
	p.inflight++
	return nil
}

// end ends an operation begin counted, and wakes a waiting Shred when it
// was the last.
func (p *Provider) end() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.inflight--
	if p.inflight == 0 && p.idle != nil {
		close(p.idle)
		p.idle = nil
	}
}

func (p *Provider) wrap(info []byte, objectID string, secret []byte) ([]byte, error) {
	if objectID == "" || len(secret) == 0 {
		return nil, ErrInvalidInput
	}
	if err := p.begin(); err != nil {
		return nil, err
	}
	defer p.end()
	ct, err := hpke.Seal(p.pub, p.hpke.kdf, p.hpke.aead, info, secret)
	if err != nil {
		return nil, fmt.Errorf("dispersal: wrap: %w", err)
	}
	return ct, nil
}

func (p *Provider) unwrap(ctx context.Context, info []byte, objectID string, wrapped []byte) ([]byte, error) {
	if objectID == "" || len(wrapped) == 0 {
		return nil, ErrInvalidInput
	}
	if err := p.begin(); err != nil {
		return nil, err
	}
	defer p.end()
	priv, err := p.key.PrivateKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("dispersal: open manifest key for unwrap: %w", err)
	}
	pt, err := hpke.Open(priv, p.hpke.kdf, p.hpke.aead, info, wrapped)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnwrap, err)
	}
	return pt, nil
}

// info binds a wrap to the suite, the purpose, the object and the block,
// each length-prefixed so no two inputs encode alike.
func (p *Provider) info(pu purpose, objectID string, block uint64) []byte {
	suite := p.suite.String()
	b := make([]byte, 0, len(infoLabel)+len(suite)+len(objectID)+1+3*4+8)
	b = binary.BigEndian.AppendUint32(b, uint32(len(infoLabel)))
	b = append(b, infoLabel...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(suite)))
	b = append(b, suite...)
	b = append(b, byte(pu))
	b = binary.BigEndian.AppendUint32(b, uint32(len(objectID)))
	b = append(b, objectID...)
	return binary.BigEndian.AppendUint64(b, block)
}
