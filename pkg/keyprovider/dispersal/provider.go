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
	"context"
	"crypto/hpke"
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

	// mu guards shredded and destroyed; unwraps hold it shared for the
	// decapsulation, so Shred waits for them and none starts after it.
	mu        sync.RWMutex
	shredded  bool
	destroyed bool
}

// New returns the provider cfg configures. It refuses a suite HPKE cannot
// run, a non-hybrid suite when policy requires one, a manifest key of
// another KEM and a manifest key whose private half can be exported.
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
	return &Provider{suite: suite, hpke: hs, pub: priv.PublicKey(), key: cfg.ManifestKey}, nil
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
func (p *Provider) Shred(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.shredded = true
	if p.destroyed {
		return nil
	}
	if err := p.key.Destroy(ctx); err != nil {
		return fmt.Errorf("dispersal: shred: %w", err)
	}
	p.destroyed = true
	return nil
}

func (p *Provider) wrap(info []byte, objectID string, secret []byte) ([]byte, error) {
	if objectID == "" || len(secret) == 0 {
		return nil, ErrInvalidInput
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.shredded {
		return nil, ErrShredded
	}
	ct, err := hpke.Seal(p.pub, p.hpke.kdf, p.hpke.aead, info, secret)
	if err != nil {
		return nil, fmt.Errorf("dispersal: wrap for object %q: %w", objectID, err)
	}
	return ct, nil
}

func (p *Provider) unwrap(ctx context.Context, info []byte, objectID string, wrapped []byte) ([]byte, error) {
	if objectID == "" || len(wrapped) == 0 {
		return nil, ErrInvalidInput
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.shredded {
		return nil, ErrShredded
	}
	priv, err := p.key.PrivateKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("dispersal: open manifest key for object %q: %w", objectID, err)
	}
	pt, err := hpke.Open(priv, p.hpke.kdf, p.hpke.aead, info, wrapped)
	if err != nil {
		return nil, fmt.Errorf("%w: object %q: %w", ErrUnwrap, objectID, err)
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
