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
	"errors"
	"fmt"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ManifestKey is the manifest key in its hardware backend.
type ManifestKey interface {
	// PrivateKey returns the HPKE private key whose decapsulation runs in
	// the backend, bound to ctx for the backend calls it makes.
	PrivateKey(ctx context.Context) (hpke.PrivateKey, error)

	// Destroy destroys the key in its backend.
	Destroy(ctx context.Context) error
}

// PostQuantumKey is an ML-KEM key held by a hardware backend: the backend
// decapsulates and destroys it.
type PostQuantumKey interface {
	crypto.Decapsulator
	Destroy(ctx context.Context) error
}

// BackendManifestKey is a manifest key that is an ECDH key of a key
// agreement backend (TPM 2.0, PKCS#11 and the like): the backend computes
// every shared secret and the private key never leaves it.
type BackendManifestKey struct {
	ka    types.KeyAgreementProvider
	attrs *types.KeyAttributes
	pub   *ecdh.PublicKey
}

// NewBackendManifestKey returns the manifest key attrs names in ka, whose
// public half is pub. The key agreement is probed once, so a key the
// backend will not run ECDH on is refused here.
func NewBackendManifestKey(ctx context.Context, ka types.KeyAgreementProvider, attrs *types.KeyAttributes, pub *ecdh.PublicKey) (*BackendManifestKey, error) {
	if ka == nil || attrs == nil || pub == nil {
		return nil, ErrNoManifestKey
	}
	if _, err := sharedSecretLen(pub.Curve()); err != nil {
		return nil, err
	}
	k := &BackendManifestKey{ka: ka, attrs: attrs, pub: pub}
	if _, err := (&backendKeyExchanger{ctx: ctx, key: k}).ECDH(pub); err != nil {
		return nil, fmt.Errorf("dispersal: probe manifest key %q: %w", attrs.CN, err)
	}
	return k, nil
}

// PrivateKey returns the DHKEM private key over the backend key.
func (k *BackendManifestKey) PrivateKey(ctx context.Context) (hpke.PrivateKey, error) {
	return hpke.NewDHKEMPrivateKey(&backendKeyExchanger{ctx: ctx, key: k})
}

// Destroy deletes the key from its backend.
func (k *BackendManifestKey) Destroy(ctx context.Context) error {
	if err := k.ka.DeleteKey(ctx, k.attrs); err != nil {
		return fmt.Errorf("dispersal: destroy manifest key %q: %w", k.attrs.CN, err)
	}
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
	classical *BackendManifestKey

	// mu guards the destroyed flags, so a retried Destroy destroys only
	// the half a failed one left.
	mu                 sync.Mutex
	pqDestroyed        bool
	classicalDestroyed bool
}

// NewHybridManifestKey returns the hybrid manifest key of pq and classical.
func NewHybridManifestKey(pq PostQuantumKey, classical *BackendManifestKey) (*HybridManifestKey, error) {
	if pq == nil || classical == nil {
		return nil, ErrNoManifestKey
	}
	return &HybridManifestKey{pq: pq, classical: classical}, nil
}

// PrivateKey returns the hybrid KEM private key over both backend keys.
func (k *HybridManifestKey) PrivateKey(ctx context.Context) (hpke.PrivateKey, error) {
	return hpke.NewHybridPrivateKey(k.pq, &backendKeyExchanger{ctx: ctx, key: k.classical})
}

// Destroy destroys both halves; either one destroyed is enough to shred,
// and both are always attempted. A retry after a failure destroys only the
// half still in its backend.
func (k *HybridManifestKey) Destroy(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	var errs []error
	if !k.pqDestroyed {
		if err := k.pq.Destroy(ctx); err != nil {
			errs = append(errs, fmt.Errorf("dispersal: destroy ML-KEM manifest key: %w", err))
		} else {
			k.pqDestroyed = true
		}
	}
	if !k.classicalDestroyed {
		if err := k.classical.Destroy(ctx); err != nil {
			errs = append(errs, err)
		} else {
			k.classicalDestroyed = true
		}
	}
	return errors.Join(errs...)
}
