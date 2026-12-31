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

//go:build integration && pkcs11

// Package dispersalkeyprovider drives SPEC row dispersal-key-provider end to
// end over a real PKCS#11 token: the manifest key is generated in the token
// and every ECDH and the deletion run through the token, object keys and
// block-key seeds are wrapped under it with the configured suite (hybrid by
// policy), and destroying the manifest key leaves a dispersed object
// unreadable.
package dispersalkeyprovider

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/dispersal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	suiteP256   = "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"
	suiteChaCha = "DHKEM-P-256/HKDF-SHA-256/ChaCha20-Poly1305"
	suiteP384   = "DHKEM-P-384/HKDF-SHA-256/AES-256-GCM"
	suiteHybrid = "DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM"
	blockSize   = 16
	objectID    = "bucket/object-1"
)

// siliconToken stands in for a hardware token over SoftHSM: the custody the
// backend reads from the token object is kept, and only SoftHSM's "held in
// software" is read as a hardware token's "held in hardware". Every ECDH and
// the deletion still run in the token.
type siliconToken struct{ *pkcs11.Backend }

func (s siliconToken) KeyCustody(ctx context.Context, attrs *types.KeyAttributes) (types.KeyCustodyReport, error) {
	r, err := s.Backend.KeyCustody(ctx, attrs)
	if r.StorageClass == types.StorageSoftware {
		r.StorageClass = types.StorageLocalHardware
	}
	return r, err
}

// measuredCustody is the claims a Verifier gives the key pub once its proof
// shows it sealed in local hardware.
func measuredCustody(pub *ecdh.PublicKey) dispersal.CustodyClaims {
	return dispersal.CustodyClaims{
		Key:                pub,
		StorageClass:       types.StorageLocalHardware,
		StorageClassClass:  claims.ClassMeasured,
		Exportability:      types.KeyNonExportable,
		ExportabilityClass: claims.ClassMeasured,
	}
}

// token opens a fresh SoftHSM token through the PKCS#11 backend.
func token(t *testing.T, label string) *pkcs11.Backend {
	t.Helper()
	tok := softhsmtest.Provision(t, label)
	b, err := pkcs11.NewBackend(&pkcs11.Config{
		Library:     tok.Library,
		TokenLabel:  tok.Label,
		PIN:         secrettest.Literal(t, []byte(tok.UserPIN)),
		SOPIN:       secrettest.Literal(t, []byte(tok.SOPIN)),
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	})
	require.NoError(t, err)
	require.NoError(t, b.Login())
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	return b
}

// tokenKey generates a P-256 key in the token and returns its attributes and
// public half; the private half stays in the token.
func tokenKey(t *testing.T, b *pkcs11.Backend, cn string) (*types.KeyAttributes, *ecdh.PublicKey) {
	t.Helper()
	attrs := &types.KeyAttributes{
		CN:            cn,
		KeyType:       backend.KEY_TYPE_TLS,
		StoreType:     backend.STORE_PKCS11,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err := b.GenerateECDSAWithCurve(attrs, elliptic.P256())
	require.NoError(t, err)
	der, err := b.GetPublicKeyBytes(attrs)
	require.NoError(t, err)
	parsed, err := x509.ParsePKIXPublicKey(der)
	require.NoError(t, err)
	pub, err := parsed.(*ecdsa.PublicKey).ECDH()
	require.NoError(t, err)
	return attrs, pub
}

// pqKey is the ML-KEM half of a hybrid manifest key.
type pqKey struct {
	mu sync.Mutex
	dk *mlkem.DecapsulationKey768
	ek crypto.Encapsulator
}

func newPQKey(t *testing.T) *pqKey {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	return &pqKey{dk: dk, ek: dk.Encapsulator()}
}

func (k *pqKey) HardwareBacked() bool              { return true }
func (k *pqKey) Encapsulator() crypto.Encapsulator { return k.ek }

func (k *pqKey) Decapsulate(ct []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.dk == nil {
		return nil, errors.New("pq key destroyed")
	}
	return k.dk.Decapsulate(ct)
}

func (k *pqKey) Destroy(context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.dk = nil
	return nil
}

func (k *pqKey) destroyed() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.dk == nil
}

// manifest is what the dispersal engine stores for one object: the wrapped
// object key, a wrapped seed per block and the sealed blocks.
type manifest struct {
	wrappedKey   []byte
	wrappedSeeds [][]byte
	blocks       [][]byte
}

func seal(t *testing.T, key, pt []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	require.NoError(t, err)
	return gcm.Seal(nil, nil, pt, nil)
}

func open(key, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nil, ct, nil)
}

// disperse seals data under a fresh object key, splits the ciphertext into
// blocks each sealed under its own seed, and wraps the key and the seeds.
func disperse(t *testing.T, p *dispersal.Provider, data []byte) *manifest {
	t.Helper()
	objectKey := make([]byte, 32)
	_, _ = rand.Read(objectKey)
	ct := seal(t, objectKey, data)
	m := &manifest{}
	var err error
	m.wrappedKey, err = p.WrapObjectKey(objectID, objectKey)
	require.NoError(t, err)
	for i := 0; len(ct) > 0; i++ {
		n := min(blockSize, len(ct))
		seed := make([]byte, 32)
		_, _ = rand.Read(seed)
		m.blocks = append(m.blocks, seal(t, seed, ct[:n]))
		ws, err := p.WrapBlockSeed(objectID, uint64(i), seed)
		require.NoError(t, err)
		m.wrappedSeeds = append(m.wrappedSeeds, ws)
		ct = ct[n:]
	}
	require.Greater(t, len(m.blocks), 2)
	return m
}

func reassemble(ctx context.Context, p *dispersal.Provider, m *manifest) ([]byte, error) {
	var ct []byte
	for i, b := range m.blocks {
		seed, err := p.UnwrapBlockSeed(ctx, objectID, uint64(i), m.wrappedSeeds[i])
		if err != nil {
			return nil, err
		}
		part, err := open(seed, b)
		if err != nil {
			return nil, err
		}
		ct = append(ct, part...)
	}
	objectKey, err := p.UnwrapObjectKey(ctx, objectID, m.wrappedKey)
	if err != nil {
		return nil, err
	}
	return open(objectKey, ct)
}

// TestDispersedObjectUnreadableAfterShred: an object dispersed under a
// manifest key in the token reads back through a provider built anew over
// the same token key, and after the manifest key is destroyed the token no
// longer holds it and the object reads through no provider.
func TestDispersedObjectUnreadableAfterShred(t *testing.T) {
	ctx := t.Context()
	b := token(t, "dispersal-shred")
	ka := siliconToken{b}
	attrs, pub := tokenKey(t, b, "dispersal-shred-p256")

	mk, err := dispersal.NewBackendManifestKey(ctx, ka, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p, err := dispersal.New(ctx, dispersal.Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	data := []byte("a dispersed object spanning several blocks of the object store")
	m := disperse(t, p, data)

	reopened, err := dispersal.NewBackendManifestKey(ctx, ka, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p2, err := dispersal.New(ctx, dispersal.Config{Suite: suiteP256, ManifestKey: reopened})
	require.NoError(t, err)
	got, err := reassemble(ctx, p2, m)
	require.NoError(t, err)
	require.Equal(t, data, got)

	require.NoError(t, p.Shred(ctx))

	_, err = reassemble(ctx, p, m)
	require.ErrorIs(t, err, dispersal.ErrShredded)
	_, err = reassemble(ctx, p2, m)
	require.ErrorIs(t, err, dispersal.ErrShredded, "a shred through one provider refuses every provider over the key")
	_, err = b.KeyCustody(ctx, attrs)
	require.Error(t, err, "the shredded manifest key is gone from the token")
	_, err = dispersal.NewBackendManifestKey(ctx, ka, attrs, pub, measuredCustody(pub))
	require.Error(t, err, "no manifest key opens over the destroyed token key")
}

// TestWrapUsesConfiguredSuite: the provider wraps with the suite it is
// configured with; a wrap made under one AEAD does not open under another
// over the same token key, and a suite whose KEM is not the key's is refused.
func TestWrapUsesConfiguredSuite(t *testing.T) {
	ctx := t.Context()
	b := token(t, "dispersal-suite")
	ka := siliconToken{b}
	attrs, pub := tokenKey(t, b, "dispersal-suite-p256")

	newProvider := func(suite string) (*dispersal.Provider, error) {
		mk, err := dispersal.NewBackendManifestKey(ctx, ka, attrs, pub, measuredCustody(pub))
		require.NoError(t, err)
		return dispersal.New(ctx, dispersal.Config{Suite: suite, ManifestKey: mk})
	}
	gcm, err := newProvider(suiteP256)
	require.NoError(t, err)
	require.Equal(t, suiteP256, gcm.Suite().String())
	chacha, err := newProvider(suiteChaCha)
	require.NoError(t, err)
	require.Equal(t, suiteChaCha, chacha.Suite().String())

	secret := []byte("object key material, 32 bytes!!")
	wrapped, err := gcm.WrapObjectKey(objectID, secret)
	require.NoError(t, err)
	got, err := gcm.UnwrapObjectKey(ctx, objectID, wrapped)
	require.NoError(t, err)
	require.Equal(t, secret, got)
	_, err = chacha.UnwrapObjectKey(ctx, objectID, wrapped)
	require.ErrorIs(t, err, dispersal.ErrUnwrap, "a wrap under AES-256-GCM does not open under ChaCha20-Poly1305")

	_, err = newProvider(suiteP384)
	require.ErrorIs(t, err, dispersal.ErrSuiteMismatch)
}

// TestHybridPolicy: under the hybrid policy a classical suite is refused,
// and a hybrid manifest key (the classical half in the token, an ML-KEM
// half) disperses an object that is unreadable once the key is destroyed,
// both halves included.
func TestHybridPolicy(t *testing.T) {
	ctx := t.Context()
	b := token(t, "dispersal-hybrid")
	ka := siliconToken{b}
	attrs, pub := tokenKey(t, b, "dispersal-hybrid-p256")
	classical, err := dispersal.NewBackendManifestKey(ctx, ka, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)

	_, err = dispersal.New(ctx, dispersal.Config{Suite: suiteP256, RequireHybrid: true, ManifestKey: classical})
	require.ErrorIs(t, err, dispersal.ErrHybridRequired)

	pq := newPQKey(t)
	hk, err := dispersal.NewHybridManifestKey(pq, classical)
	require.NoError(t, err)
	p, err := dispersal.New(ctx, dispersal.Config{Suite: suiteHybrid, RequireHybrid: true, ManifestKey: hk})
	require.NoError(t, err)
	require.True(t, p.Suite().Hybrid())

	data := []byte("a hybrid-wrapped object dispersed over the object store")
	m := disperse(t, p, data)
	got, err := reassemble(ctx, p, m)
	require.NoError(t, err)
	require.Equal(t, data, got)

	require.NoError(t, p.Shred(ctx))
	_, err = reassemble(ctx, p, m)
	require.ErrorIs(t, err, dispersal.ErrShredded)
	require.True(t, pq.destroyed(), "the ML-KEM half is destroyed")
	_, err = b.KeyCustody(ctx, attrs)
	require.Error(t, err, "the classical half is gone from the token")
}

// TestManifestKeyNeverLeavesBackend: the manifest key is a non-extractable
// token key and the provider holds no copy of it: a key the token holds in
// software, or one marked exportable, is refused as a manifest key.
func TestManifestKeyNeverLeavesBackend(t *testing.T) {
	ctx := t.Context()
	b := token(t, "dispersal-custody")
	attrs, pub := tokenKey(t, b, "dispersal-custody-p256")

	custody, err := b.KeyCustody(ctx, attrs)
	require.NoError(t, err)
	require.Equal(t, types.KeyNonExportable, custody.Exportability, "the token key is not extractable")

	_, err = dispersal.NewBackendManifestKey(ctx, b, attrs, pub, measuredCustody(pub))
	require.ErrorIs(t, err, dispersal.ErrNotHardwareBacked, "a software token is not a hardware backend")

	exportable := *attrs
	exportable.Exportable = true
	_, err = dispersal.NewBackendManifestKey(ctx, siliconToken{b}, &exportable, pub, measuredCustody(pub))
	require.ErrorIs(t, err, dispersal.ErrManifestKeyExportable)
}
