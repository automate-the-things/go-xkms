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
	"time"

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

	// OperatorPolicy and TenantPolicy limit the suite (use
	// key-release-wrap, docs/crypto-agility/engineering.md section 4). A
	// wrap is a new use, refused with cryptoagility.ErrNoAllowedAlgorithm
	// outside either policy; a stored wrap still opens under a retired
	// suite until its VerifyUntil, then
	// cryptoagility.ErrAlgorithmRetired. A nil policy limits nothing.
	OperatorPolicy *cryptoagility.Policy
	TenantPolicy   *cryptoagility.Policy
}

// Provider wraps the object keys and block-key seeds of dispersed objects
// under one manifest key. It is safe for concurrent use.
type Provider struct {
	suite cryptoagility.Suite
	hpke  hpkeSuite
	pub   hpke.PublicKey
	key   ManifestKey

	operatorPolicy *cryptoagility.Policy
	tenantPolicy   *cryptoagility.Policy

	// st is the manifest key's shred state, shared with every Provider
	// over the same key: a Shred through any of them refuses them all.
	st *shredState
}

// New returns the provider cfg configures. It refuses a suite HPKE cannot
// run, a non-hybrid suite when policy requires one, a manifest key that is
// not one of this package's key types (whose constructors refuse a key that
// is not hardware-backed or is exportable), a manifest key of another KEM, a
// manifest key whose private half is in process memory, a shredded manifest
// key, a classical key already serving as the half of a hybrid key, and a
// manifest key whose public half does not open through its private half:
// New wraps a random secret to the public key and opens it through the
// backend, so no object is ever wrapped to a key the backend cannot open.
//
// New refuses an invalid policy, and a suite the policies permit neither to
// wrap nor to open, before it uses the key. Over a retired suite inside its
// grace period it returns a provider that opens stored wraps and refuses new
// ones.
func New(ctx context.Context, cfg Config) (*Provider, error) {
	if cfg.ManifestKey == nil {
		return nil, ErrNoManifestKey
	}
	var (
		st      *shredState
		classic *keyEntry
	)
	switch k := cfg.ManifestKey.(type) {
	case *BackendManifestKey:
		if k == nil || k.entry == nil {
			return nil, ErrNoManifestKey
		}
		st, classic = &k.entry.st, k.entry
	case *HybridManifestKey:
		if k == nil || k.pq == nil {
			return nil, ErrNoManifestKey
		}
		st = &k.st
	case *PostQuantumManifestKey:
		if k == nil || k.entry == nil {
			return nil, ErrNoManifestKey
		}
		st = &k.entry.st
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedManifestKey, cfg.ManifestKey)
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
	for _, policy := range []*cryptoagility.Policy{cfg.OperatorPolicy, cfg.TenantPolicy} {
		if err := policy.Validate(); err != nil {
			return nil, fmt.Errorf("dispersal: crypto policy: %w", err)
		}
	}
	p := &Provider{
		suite: suite, hpke: hs, key: cfg.ManifestKey, st: st,
		operatorPolicy: cfg.OperatorPolicy, tenantPolicy: cfg.TenantPolicy,
	}
	if err := p.permitUnwrap(); err != nil {
		return nil, err
	}
	if err := st.begin(); err != nil {
		return nil, err
	}
	defer st.end()
	priv, err := cfg.ManifestKey.privateKey(ctx)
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
	if classic != nil {
		if err := classic.claim(roleClassical); err != nil {
			return nil, err
		}
	}
	p.pub = pub
	return p, nil
}

// permitWrap refuses a wrap under a suite a policy does not allow for new
// use, a retired one included.
func (p *Provider) permitWrap() error {
	name := cryptoagility.Name(p.suite.String())
	if err := cryptoagility.Permit(cryptoagility.UseKeyReleaseWrap, name, p.operatorPolicy, p.tenantPolicy); err != nil {
		return fmt.Errorf("dispersal: wrap: %w", err)
	}
	return nil
}

// permitUnwrap refuses to open a wrap under a suite a policy does not
// allow, or one it retired once the grace period has ended.
func (p *Provider) permitUnwrap() error {
	name := cryptoagility.Name(p.suite.String())
	if err := cryptoagility.PermitVerify(cryptoagility.UseKeyReleaseWrap, name, p.operatorPolicy, p.tenantPolicy, time.Now()); err != nil {
		return fmt.Errorf("dispersal: unwrap: %w", err)
	}
	return nil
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
// key in its backend. Every Provider over the key refuses every operation
// from the call on, even when the backend fails to destroy the key or ctx
// ends first. Shred waits for the wraps and unwraps already in flight on
// any of them, under ctx: when ctx ends first it returns
// ErrShredInterrupted without destroying the key. On a failure a later
// Shred, through any Provider over the key, tries again; once the key is
// destroyed Shred returns nil.
func (p *Provider) Shred(ctx context.Context) error {
	return p.key.Destroy(ctx)
}

func (p *Provider) wrap(info []byte, objectID string, secret []byte) ([]byte, error) {
	if objectID == "" || len(secret) == 0 {
		return nil, ErrInvalidInput
	}
	if err := p.permitWrap(); err != nil {
		return nil, err
	}
	if err := p.st.begin(); err != nil {
		return nil, err
	}
	defer p.st.end()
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
	if err := p.permitUnwrap(); err != nil {
		return nil, err
	}
	if err := p.st.begin(); err != nil {
		return nil, err
	}
	defer p.st.end()
	priv, err := p.key.privateKey(ctx)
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
