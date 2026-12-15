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
	"crypto"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ManifestKey is the manifest key in its hardware backend. It is sealed:
// only [*BackendManifestKey] and [*HybridManifestKey], whose constructors
// check that the key is hardware-backed and not exportable, implement it,
// and [New] refuses any other type, a wrapper that embeds one included.
type ManifestKey interface {
	// PrivateKey returns the HPKE private key whose decapsulation runs in
	// the backend, bound to ctx for the backend calls it makes.
	PrivateKey(ctx context.Context) (hpke.PrivateKey, error)

	// Destroy crypto-shreds the key: every Provider over it refuses from
	// the call on, and the key is destroyed in its backend once the wraps
	// and unwraps in flight end.
	Destroy(ctx context.Context) error

	// sealed restricts ManifestKey to this package's key types.
	sealed()
}

// PostQuantumKey is an ML-KEM key held by a hardware backend: the backend
// decapsulates and destroys it.
type PostQuantumKey interface {
	crypto.Decapsulator
	Destroy(ctx context.Context) error

	// HardwareBacked reports that the private key is held by a hardware
	// backend and cannot be exported from it. [NewHybridManifestKey]
	// refuses a key that reports false.
	HardwareBacked() bool
}

// keyRole records what a backend key serves, so one backend key is never
// both a classical manifest key and the half of a hybrid one, nor the half
// of two hybrid keys: destroying a half shreds its hybrid key, and would
// leave wraps under another key that shares it unopenable.
const (
	roleUnclaimed int32 = iota
	roleClassical
	roleHybrid
)

// keyEntry is the state of one backend key, shared by every struct and
// every Provider over it: the role it was claimed for and its shred state.
// It is found by the key's public half (see [registerKey]), so a second
// struct for the same backend key shares it.
type keyEntry struct {
	// role is guarded by keys.mu.
	role int32
	st   shredState
}

// keys is the registry of backend keys by public half. An entry leaves it
// when its key is destroyed; the structs that hold it stay shredded.
var keys struct {
	mu sync.Mutex
	m  map[string]*keyEntry
}

// registerKey returns the entry of the backend key id, creating it.
func registerKey(id string) *keyEntry {
	keys.mu.Lock()
	defer keys.mu.Unlock()
	if e, ok := keys.m[id]; ok {
		return e
	}
	if keys.m == nil {
		keys.m = make(map[string]*keyEntry)
	}
	e := &keyEntry{}
	keys.m[id] = e
	return e
}

// unregisterKey removes e, the entry of the destroyed key id.
func unregisterKey(id string, e *keyEntry) {
	keys.mu.Lock()
	defer keys.mu.Unlock()
	if keys.m[id] == e {
		delete(keys.m, id)
	}
}

// claim claims e for role. A classical key may back several providers (they
// share its shred state); a key claimed for another role, a hybrid half
// claimed again and a shredded key are refused.
func (e *keyEntry) claim(role int32) error {
	keys.mu.Lock()
	defer keys.mu.Unlock()
	if e.st.isShredded() {
		return ErrShredded
	}
	switch {
	case e.role == roleUnclaimed:
		e.role = role
		return nil
	case e.role == role && role == roleClassical:
		return nil
	}
	return ErrManifestKeyShared
}

// shredState is the shred state of a manifest key, shared by every
// Provider over it. Every wrap and unwrap counts itself in flight while it
// runs; shred marks the key shredded first, so none starts after it, then
// waits for idle under its context before it destroys the key.
type shredState struct {
	// mu guards shredded, inflight and idle.
	mu       sync.Mutex
	shredded bool
	inflight int
	idle     chan struct{}

	// destroyMu serialises the destroy and guards destroyed.
	destroyMu sync.Mutex
	destroyed bool
}

// isShredded reports whether shred was called.
func (s *shredState) isShredded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shredded
}

// begin counts an operation in flight; it refuses once the key is
// shredded. Every successful begin is paired with one end.
func (s *shredState) begin() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shredded {
		return ErrShredded
	}
	s.inflight++
	return nil
}

// end ends an operation begin counted, and wakes a waiting shred when it
// was the last.
func (s *shredState) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inflight--
	if s.inflight == 0 && s.idle != nil {
		close(s.idle)
		s.idle = nil
	}
}

// shred marks the key shredded, waits under ctx for the operations in
// flight and runs destroy once: a destroy that succeeded is not run again,
// and one that failed is retried by the next shred.
func (s *shredState) shred(ctx context.Context, destroy func(context.Context) error) error {
	s.mu.Lock()
	s.shredded = true
	var idle chan struct{}
	if s.inflight > 0 {
		if s.idle == nil {
			s.idle = make(chan struct{})
		}
		idle = s.idle
	}
	s.mu.Unlock()
	if idle != nil {
		select {
		case <-idle:
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", ErrShredInterrupted, context.Cause(ctx))
		}
	}

	s.destroyMu.Lock()
	defer s.destroyMu.Unlock()
	if s.destroyed {
		return nil
	}
	if err := destroy(ctx); err != nil {
		return fmt.Errorf("dispersal: shred: %w", err)
	}
	s.destroyed = true
	return nil
}

// BackendManifestKey is a manifest key that is an ECDH key of a key
// agreement backend (TPM 2.0, PKCS#11 and the like): the backend computes
// every shared secret and the private key never leaves it.
type BackendManifestKey struct {
	ka    types.KeyAgreementProvider
	attrs *types.KeyAttributes
	pub   *ecdh.PublicKey

	// id names the backend key in the registry; entry is its state.
	id    string
	entry *keyEntry
}

func (*BackendManifestKey) sealed() {}

// NewBackendManifestKey returns the manifest key attrs names in ka, whose
// public half is pub. It refuses a key attrs marks exportable and a backend
// that is not hardware-backed, so the private key has no copy outside the
// backend. It proves pub is the public half of the backend key: the backend's
// shared secret with a fresh ephemeral key must equal the one computed
// locally from pub, so a stale or substituted public key is refused here and
// nothing is ever wrapped to a key the backend does not hold.
//
// Every BackendManifestKey of one backend key (one public half) shares its
// role and its shred state: once one is destroyed, through it or a Provider
// over it, every Provider over any of them refuses.
func NewBackendManifestKey(ctx context.Context, ka types.KeyAgreementProvider, attrs *types.KeyAttributes, pub *ecdh.PublicKey) (*BackendManifestKey, error) {
	if ka == nil || attrs == nil || pub == nil {
		return nil, ErrNoManifestKey
	}
	if attrs.Exportable {
		return nil, fmt.Errorf("%w: key %q is marked exportable", ErrManifestKeyExportable, attrs.CN)
	}
	if !ka.Capabilities().HardwareBacked {
		return nil, fmt.Errorf("%w: backend %q", ErrNotHardwareBacked, ka.Type())
	}
	if _, err := sharedSecretLen(pub.Curve()); err != nil {
		return nil, err
	}
	k := &BackendManifestKey{ka: ka, attrs: attrs, pub: pub, id: classicalKeyID(pub)}
	eph, err := pub.Curve().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("dispersal: probe manifest key %q: ephemeral key: %w", attrs.CN, err)
	}
	local, err := eph.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("dispersal: probe manifest key %q: local ECDH: %w", attrs.CN, err)
	}
	defer clear(local)
	remote, err := (&backendKeyExchanger{ctx: ctx, key: k}).ECDH(eph.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("dispersal: probe manifest key %q: %w", attrs.CN, err)
	}
	defer clear(remote)
	if subtle.ConstantTimeCompare(local, remote) != 1 {
		return nil, fmt.Errorf("%w: key %q", ErrManifestKeyMismatch, attrs.CN)
	}
	k.entry = registerKey(k.id)
	return k, nil
}

// classicalKeyID is the registry name of the ECDH key whose public half is
// pub.
func classicalKeyID(pub *ecdh.PublicKey) string {
	return fmt.Sprintf("ecdh/%v/%x", pub.Curve(), pub.Bytes())
}

// PrivateKey returns the DHKEM private key over the backend key.
func (k *BackendManifestKey) PrivateKey(ctx context.Context) (hpke.PrivateKey, error) {
	return hpke.NewDHKEMPrivateKey(&backendKeyExchanger{ctx: ctx, key: k})
}

// Destroy crypto-shreds the key and deletes it from its backend. It
// refuses the half of a hybrid key: destroy that through its
// [HybridManifestKey], so its providers refuse too.
func (k *BackendManifestKey) Destroy(ctx context.Context) error {
	if k.entry == nil {
		return ErrNoManifestKey
	}
	if err := k.entry.claim(roleClassical); err != nil && !errors.Is(err, ErrShredded) {
		return fmt.Errorf("%w: destroy the hybrid manifest key it is a half of", err)
	}
	return k.entry.st.shred(ctx, k.deleteKey)
}

// deleteKey deletes the key from its backend and its entry from the
// registry.
func (k *BackendManifestKey) deleteKey(ctx context.Context) error {
	if err := k.ka.DeleteKey(ctx, k.attrs); err != nil {
		return fmt.Errorf("dispersal: destroy manifest key %q: %w", k.attrs.CN, err)
	}
	unregisterKey(k.id, k.entry)
	return nil
}

// sharedSecretLen returns the raw ECDH shared secret length of curve.
func sharedSecretLen(curve ecdh.Curve) (int, error) {
	switch curve {
	case ecdh.P256(), ecdh.X25519():
		return 32, nil
	case ecdh.P384():
		return 48, nil
	case ecdh.P521():
		return 66, nil
	}
	return 0, ErrUnsupportedCurve
}

// backendKeyExchanger is an ecdh.KeyExchanger over a backend key, for one
// call's context.
type backendKeyExchanger struct {
	ctx context.Context //nolint:containedctx // ecdh.KeyExchanger takes no context
	key *BackendManifestKey
}

// PublicKey returns the manifest key's public half.
func (x *backendKeyExchanger) PublicKey() *ecdh.PublicKey { return x.key.pub }

// Curve returns the manifest key's curve.
func (x *backendKeyExchanger) Curve() ecdh.Curve { return x.key.pub.Curve() }

// ECDH returns the raw shared secret with peer, computed by the backend.
func (x *backendKeyExchanger) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	if peer == nil || peer.Curve() != x.key.pub.Curve() {
		return nil, ErrUnsupportedCurve
	}
	n, err := sharedSecretLen(peer.Curve())
	if err != nil {
		return nil, err
	}
	return x.key.ka.DeriveKeyECDH(x.ctx, x.key.attrs, peer.Bytes(), &types.KDFParams{
		Algorithm: types.KDFAlgorithmRaw,
		KeyLength: n,
	})
}

// HybridManifestKey is a manifest key that pairs a backend ML-KEM key with a
// backend ECDH key, for the hybrid suites.
type HybridManifestKey struct {
	pq        PostQuantumKey
	pqID      string
	pqEntry   *keyEntry
	classical *BackendManifestKey

	// st is the shred state of every Provider over the key.
	st shredState

	// pqDestroyed and classicalDestroyed are guarded by st.destroyMu, so a
	// retried Destroy destroys only the half a failed one left.
	pqDestroyed        bool
	classicalDestroyed bool
}

func (*HybridManifestKey) sealed() {}

// NewHybridManifestKey returns the hybrid manifest key of pq and classical.
// It takes ownership of both halves: a half already claimed, by a Provider
// or another hybrid key (through any struct over the same backend key), is
// refused, and classical is refused as a Provider's manifest key from then
// on. It refuses a pq that is not hardware-backed.
func NewHybridManifestKey(pq PostQuantumKey, classical *BackendManifestKey) (*HybridManifestKey, error) {
	if pq == nil || classical == nil || classical.entry == nil {
		return nil, ErrNoManifestKey
	}
	if !pq.HardwareBacked() {
		return nil, fmt.Errorf("%w: ML-KEM manifest key", ErrNotHardwareBacked)
	}
	ek := pq.Encapsulator()
	if ek == nil {
		return nil, ErrNoManifestKey
	}
	pqID := fmt.Sprintf("mlkem/%x", ek.Bytes())
	pqEntry := registerKey(pqID)
	if err := pqEntry.claim(roleHybrid); err != nil {
		return nil, fmt.Errorf("ML-KEM half: %w", err)
	}
	if err := classical.entry.claim(roleHybrid); err != nil {
		unclaim(pqID, pqEntry)
		return nil, err
	}
	return &HybridManifestKey{pq: pq, pqID: pqID, pqEntry: pqEntry, classical: classical}, nil
}

// unclaim releases the hybrid claim of an entry no key took.
func unclaim(id string, e *keyEntry) {
	keys.mu.Lock()
	defer keys.mu.Unlock()
	e.role = roleUnclaimed
	if keys.m[id] == e {
		delete(keys.m, id)
	}
}

// PrivateKey returns the hybrid KEM private key over both backend keys.
func (k *HybridManifestKey) PrivateKey(ctx context.Context) (hpke.PrivateKey, error) {
	return hpke.NewHybridPrivateKey(k.pq, &backendKeyExchanger{ctx: ctx, key: k.classical})
}

// Destroy crypto-shreds the key and destroys both halves; either one
// destroyed is enough to shred the hybrid wraps (no half serves another
// key, see [NewHybridManifestKey]), and both are always attempted. A retry
// after a failure destroys only the half still in its backend.
func (k *HybridManifestKey) Destroy(ctx context.Context) error {
	return k.st.shred(ctx, k.destroyHalves)
}

// destroyHalves destroys the halves still in their backends; shred holds
// st.destroyMu.
func (k *HybridManifestKey) destroyHalves(ctx context.Context) error {
	var errs []error
	if !k.pqDestroyed {
		if err := k.pq.Destroy(ctx); err != nil {
			errs = append(errs, fmt.Errorf("dispersal: destroy ML-KEM manifest key: %w", err))
		} else {
			k.pqDestroyed = true
			unregisterKey(k.pqID, k.pqEntry)
		}
	}
	if !k.classicalDestroyed {
		if err := k.classical.deleteKey(ctx); err != nil {
			errs = append(errs, err)
		} else {
			k.classicalDestroyed = true
		}
	}
	return errors.Join(errs...)
}
