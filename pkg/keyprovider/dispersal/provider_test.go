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
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testing/fipstest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	suiteP256    = "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"
	suiteHybrid  = "DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM"
	blockSize    = 16
	objectIDTest = "tenant-a/bucket/object-1"
)

// backendKey generates an ECDH manifest key on curve in a software key
// backend, standing in for a hardware one: the key stays in the backend
// and every shared secret is the backend's.
func backendKey(t *testing.T, curve elliptic.Curve) (*BackendManifestKey, types.KeyAgreementProvider, *types.KeyAttributes) {
	t.Helper()
	soft, attrs, pub := softwareKey(t, curve)
	ka := hardwareBackend{soft}
	mk, err := NewBackendManifestKey(t.Context(), ka, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	return mk, ka, attrs
}

// softwareKey generates an ECDH key on curve in a software key backend and
// returns the backend, the key's attributes and its public half.
func softwareKey(t *testing.T, curve elliptic.Curve) (types.KeyAgreementProvider, *types.KeyAttributes, *ecdh.PublicKey) {
	t.Helper()
	kp, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	attrs := &types.KeyAttributes{
		CN:            "manifest-" + curve.Params().Name,
		StoreType:     types.ParseStoreType(string(kp.Type())),
		KeyType:       types.KeyTypeSigning,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: curve},
	}
	_, err = kp.GenerateKey(t.Context(), attrs)
	require.NoError(t, err)
	signer, err := kp.Signer(t.Context(), attrs)
	require.NoError(t, err)
	pub, err := signer.Public().(*ecdsa.PublicKey).ECDH()
	require.NoError(t, err)
	ka, ok := kp.(types.KeyAgreementProvider)
	require.True(t, ok)
	return ka, attrs, pub
}

// hardwareBackend is a software key backend that reports itself
// hardware-backed, standing in for a TPM or PKCS#11 backend.
type hardwareBackend struct{ types.KeyAgreementProvider }

func (b hardwareBackend) Capabilities() types.Capabilities {
	c := b.KeyAgreementProvider.Capabilities()
	c.HardwareBacked = true
	return c
}

// KeyCustody reports every key sealed in hardware, as a hardware backend
// reports a token-generated key.
func (hardwareBackend) KeyCustody(context.Context, *types.KeyAttributes) (types.KeyCustodyReport, error) {
	return hardwareReport(types.KeyNonExportable), nil
}

// hardwareReport is the report of a key a hardware backend holds.
func hardwareReport(exportability types.KeyExportability) types.KeyCustodyReport {
	return types.KeyCustodyReport{
		StorageClass:  types.StorageLocalHardware,
		Locality:      types.KeyLocalityAttachedDevice,
		Exportability: exportability,
		Module:        types.ModuleIdentity{Model: "test"},
	}
}

// measuredCustody is the claims a Verifier gives the key pub once its proof
// shows it sealed in local hardware. Only this package can build it.
func measuredCustody(pub *ecdh.PublicKey) CustodyClaims {
	return CustodyClaims{
		key:                pub,
		storageClass:       types.StorageLocalHardware,
		storageClassClass:  claims.ClassMeasured,
		exportability:      types.KeyNonExportable,
		exportabilityClass: claims.ClassMeasured,
	}
}

// KeyAgreementProvider is the backend the test doubles wrap: a key
// agreement backend that reports key custody, as [NewBackendManifestKey]
// requires.
type KeyAgreementProvider interface {
	types.KeyAgreementProvider
	types.KeyCustodyReporter
}

// pqKey is an ML-KEM-768 key standing in for one in a hardware backend.
type pqKey struct {
	mu        sync.Mutex
	dk        *mlkem.DecapsulationKey768
	ek        crypto.Encapsulator
	destroyed int
	failOnce  error
	software  bool
}

func (k *pqKey) HardwareBacked() bool { return !k.software }

func newPQKey(t *testing.T) *pqKey {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	return &pqKey{dk: dk, ek: dk.Encapsulator()}
}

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
	if err := k.failOnce; err != nil {
		k.failOnce = nil
		return err
	}
	k.dk = nil
	k.destroyed++
	return nil
}

// exportableKey is a manifest key held in process memory.
type exportableKey struct{ priv hpke.PrivateKey }

func (k exportableKey) privateKey(context.Context) (hpke.PrivateKey, error) { return k.priv, nil }
func (k exportableKey) Destroy(context.Context) error                       { return nil }
func (exportableKey) sealed()                                               {}

// embeddingKey embeds a backend manifest key, so it carries the sealed
// method, and overrides its private half with one in process memory.
type embeddingKey struct {
	*BackendManifestKey
	priv hpke.PrivateKey
}

func (k embeddingKey) privateKey(context.Context) (hpke.PrivateKey, error) { return k.priv, nil }

// testBackend is a hardware backend whose ECDH can be made to fail or to
// block until released, and that counts the deletes it runs.
type testBackend struct {
	KeyAgreementProvider
	fail    atomic.Bool
	block   atomic.Bool
	entered chan struct{}
	release chan struct{}
	deletes atomic.Int32
}

func newTestBackend(t *testing.T, curve elliptic.Curve) (*testBackend, *types.KeyAttributes, *ecdh.PublicKey) {
	t.Helper()
	soft, attrs, pub := softwareKey(t, curve)
	return &testBackend{
		KeyAgreementProvider: hardwareBackend{soft},
		entered:              make(chan struct{}),
		release:              make(chan struct{}),
	}, attrs, pub
}

func (b *testBackend) DeriveKeyECDH(ctx context.Context, attrs *types.KeyAttributes, peer []byte, params *types.KDFParams) ([]byte, error) {
	if b.fail.Load() {
		return nil, errBroken
	}
	if b.block.Load() {
		b.entered <- struct{}{}
		<-b.release
	}
	return b.KeyAgreementProvider.DeriveKeyECDH(ctx, attrs, peer, params)
}

func (b *testBackend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	b.deletes.Add(1)
	return b.KeyAgreementProvider.DeleteKey(ctx, attrs)
}

// manifest is what a dispersal engine keeps for a dispersed object.
type manifest struct {
	objectID     string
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

// disperse encrypts data under a fresh object key, cuts the ciphertext into
// blocks each sealed under its own seed, and wraps the key and the seeds
// with p, as a dispersal engine does.
func disperse(t *testing.T, p *Provider, objectID string, data []byte) *manifest {
	t.Helper()
	objectKey := make([]byte, 32)
	_, _ = rand.Read(objectKey)
	ct := seal(t, objectKey, data)
	m := &manifest{objectID: objectID}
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
	return m
}

// reassemble reads a dispersed object back through p.
func reassemble(ctx context.Context, p *Provider, m *manifest) ([]byte, error) {
	var ct []byte
	for i, b := range m.blocks {
		seed, err := p.UnwrapBlockSeed(ctx, m.objectID, uint64(i), m.wrappedSeeds[i])
		if err != nil {
			return nil, err
		}
		part, err := open(seed, b)
		if err != nil {
			return nil, err
		}
		ct = append(ct, part...)
	}
	objectKey, err := p.UnwrapObjectKey(ctx, m.objectID, m.wrappedKey)
	if err != nil {
		return nil, err
	}
	return open(objectKey, ct)
}

func TestDispersedObjectUnreadableAfterShred(t *testing.T) {
	mk, kp, attrs := backendKey(t, elliptic.P256())
	p, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	data := []byte("a dispersed object spanning several blocks of the store")
	m := disperse(t, p, objectIDTest, data)
	require.Greater(t, len(m.blocks), 2)

	got, err := reassemble(t.Context(), p, m)
	require.NoError(t, err)
	require.Equal(t, data, got)

	require.NoError(t, p.Shred(t.Context()))

	_, err = reassemble(t.Context(), p, m)
	require.ErrorIs(t, err, ErrShredded)
	_, err = p.WrapObjectKey("another", []byte("k"))
	require.ErrorIs(t, err, ErrShredded)

	// The key is gone from the backend, not only refused by the provider:
	// a provider rebuilt over the same backend key cannot open the
	// manifest, and neither can a direct HPKE open through the backend.
	_, err = NewBackendManifestKey(t.Context(), kp, attrs, mk.pub, measuredCustody(mk.pub))
	require.Error(t, err)
	priv, err := mk.privateKey(t.Context())
	require.NoError(t, err)
	_, err = hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), p.info(purposeObjectKey, objectIDTest, 0), m.wrappedKey)
	require.Error(t, err)
	for i, ws := range m.wrappedSeeds {
		_, err = hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), p.info(purposeBlockSeed, objectIDTest, uint64(i)), ws)
		require.Error(t, err)
	}
	// A second Shred is a no-op.
	require.NoError(t, p.Shred(t.Context()))
}

func TestWrapUsesConfiguredSuite(t *testing.T) {
	cases := []struct {
		suite string
		curve elliptic.Curve
		kem   hpke.KEM
		kdf   hpke.KDF
		aead  hpke.AEAD
		other hpke.AEAD
	}{
		{suiteP256, elliptic.P256(), hpke.DHKEM(ecdh.P256()), hpke.HKDFSHA256(), hpke.AES256GCM(), hpke.ChaCha20Poly1305()},
		{"DHKEM-P-256/HKDF-SHA-384/ChaCha20-Poly1305", elliptic.P256(), hpke.DHKEM(ecdh.P256()), hpke.HKDFSHA384(), hpke.ChaCha20Poly1305(), hpke.AES256GCM()},
		{"DHKEM-P-384/HKDF-SHA-512/AES-128-GCM", elliptic.P384(), hpke.DHKEM(ecdh.P384()), hpke.HKDFSHA512(), hpke.AES128GCM(), hpke.AES256GCM()},
	}
	for _, tc := range cases {
		t.Run(tc.suite, func(t *testing.T) {
			mk, _, _ := backendKey(t, tc.curve)
			p, err := New(t.Context(), Config{Suite: tc.suite, ManifestKey: mk})
			if tc.aead.ID() == hpke.ChaCha20Poly1305().ID() && !fipstest.OutsideFIPSAfterRefusal(t, err, nil) {
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.suite, p.Suite().String())

			secret := []byte("object key material")
			ct, err := p.WrapObjectKey(objectIDTest, secret)
			require.NoError(t, err)
			priv, err := mk.privateKey(t.Context())
			require.NoError(t, err)
			require.Equal(t, tc.kem.ID(), priv.KEM().ID())
			info := p.info(purposeObjectKey, objectIDTest, 0)
			pt, err := hpke.Open(priv, tc.kdf, tc.aead, info, ct)
			require.NoError(t, err, "wrapped key opens with the configured suite")
			require.Equal(t, secret, pt)
			_, err = hpke.Open(priv, tc.kdf, tc.other, info, ct)
			require.Error(t, err, "wrapped key does not open with another AEAD")
		})
	}
}

func TestHybridPolicy(t *testing.T) {
	mk, _, _ := backendKey(t, elliptic.P256())
	_, err := New(t.Context(), Config{Suite: suiteP256, RequireHybrid: true, ManifestKey: mk})
	require.ErrorIs(t, err, ErrHybridRequired)

	pq := newPQKey(t)
	hk, err := NewHybridManifestKey(pq, mk)
	require.NoError(t, err)
	p, err := New(t.Context(), Config{Suite: suiteHybrid, RequireHybrid: true, ManifestKey: hk})
	require.NoError(t, err)
	require.True(t, p.Suite().Hybrid())

	m := disperse(t, p, objectIDTest, []byte("hybrid wrapped object"))
	priv, err := hk.privateKey(t.Context())
	require.NoError(t, err)
	require.Equal(t, hpke.MLKEM768P256().ID(), priv.KEM().ID())
	got, err := reassemble(t.Context(), p, m)
	require.NoError(t, err)
	require.Equal(t, []byte("hybrid wrapped object"), got)

	// A hybrid suite over a classical-only key is refused.
	_, err = New(t.Context(), Config{Suite: suiteHybrid, ManifestKey: mk})
	require.ErrorIs(t, err, ErrSuiteMismatch)

	require.NoError(t, p.Shred(t.Context()))
	require.Equal(t, 1, pq.destroyed)
	_, err = NewBackendManifestKey(t.Context(), mk.ka, mk.callAttrs(), mk.pub, measuredCustody(mk.pub))
	require.Error(t, err, "the classical half is destroyed too")
}

func TestManifestKeyNeverLeavesBackend(t *testing.T) {
	soft, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	require.NoError(t, err)
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: exportableKey{soft}})
	require.ErrorIs(t, err, ErrUnsupportedManifestKey, "a key of another type is refused")

	softHybrid, err := hpke.MLKEM768P256().GenerateKey()
	require.NoError(t, err)
	_, err = New(t.Context(), Config{Suite: suiteHybrid, ManifestKey: exportableKey{softHybrid}})
	require.ErrorIs(t, err, ErrUnsupportedManifestKey)

	mk, _, _ := backendKey(t, elliptic.P256())
	// A wrapper that embeds a checked key, to carry its sealed method, and
	// hides a non-exportable in-memory key behind it is refused too.
	hidden, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	hiddenPriv, err := hpke.NewDHKEMPrivateKey(hidden)
	require.NoError(t, err)
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: embeddingKey{mk, hiddenPriv}})
	require.ErrorIs(t, err, ErrUnsupportedManifestKey, "an embedding wrapper is refused")
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: (*BackendManifestKey)(nil)})
	require.ErrorIs(t, err, ErrNoManifestKey)
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: &BackendManifestKey{}})
	require.ErrorIs(t, err, ErrNoManifestKey, "a zero key is refused")
	_, err = New(t.Context(), Config{Suite: suiteHybrid, ManifestKey: &HybridManifestKey{}})
	require.ErrorIs(t, err, ErrNoManifestKey)
	priv, err := mk.privateKey(t.Context())
	require.NoError(t, err)
	_, err = priv.Bytes()
	require.Error(t, err, "a backend manifest key does not serialise")
	hk, err := NewHybridManifestKey(newPQKey(t), mk)
	require.NoError(t, err)
	hpriv, err := hk.privateKey(t.Context())
	require.NoError(t, err)
	_, err = hpriv.Bytes()
	require.Error(t, err, "a hybrid backend manifest key does not serialise")
}

func TestNewRefusals(t *testing.T) {
	mk, _, _ := backendKey(t, elliptic.P256())
	for _, tc := range []struct {
		name string
		cfg  Config
		want error
	}{
		{"no manifest key", Config{Suite: suiteP256}, ErrNoManifestKey},
		{"empty suite", Config{ManifestKey: mk}, ErrUnsupportedSuite},
		{"malformed suite", Config{Suite: "AES", ManifestKey: mk}, ErrUnsupportedSuite},
		{"ML-KEM-512 has no HPKE KEM", Config{Suite: "ML-KEM-512/HKDF-SHA-256/AES-256-GCM", ManifestKey: mk}, ErrUnsupportedSuite},
		{"hybrid pair HPKE does not define", Config{Suite: "DHKEM-P-521+ML-KEM-1024/HKDF-SHA-256/AES-256-GCM", ManifestKey: mk}, ErrUnsupportedSuite},
		{"SHA3 KDF", Config{Suite: "DHKEM-P-256/HKDF-SHA3-256/AES-256-GCM", ManifestKey: mk}, ErrUnsupportedSuite},
		{"XChaCha AEAD", Config{Suite: "DHKEM-P-256/HKDF-SHA-256/XChaCha20-Poly1305", ManifestKey: mk}, ErrUnsupportedSuite},
		{"key of another curve", Config{Suite: "DHKEM-P-384/HKDF-SHA-256/AES-256-GCM", ManifestKey: mk}, ErrSuiteMismatch},
		{"classical key under pure ML-KEM-768", Config{Suite: "ML-KEM-768/HKDF-SHA-256/AES-256-GCM", ManifestKey: mk}, ErrSuiteMismatch},
		{"classical key under pure ML-KEM-1024", Config{Suite: "ML-KEM-1024/HKDF-SHA-256/AES-256-GCM", ManifestKey: mk}, ErrSuiteMismatch},
		{"key of another type", Config{Suite: suiteP256, ManifestKey: brokenKey{}}, ErrUnsupportedManifestKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := New(t.Context(), tc.cfg)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, p)
		})
	}

	_, err := NewBackendManifestKey(t.Context(), nil, nil, nil, CustodyClaims{})
	require.ErrorIs(t, err, ErrNoManifestKey)
	_, err = NewHybridManifestKey(nil, mk)
	require.ErrorIs(t, err, ErrNoManifestKey)
	// A public half that is not the backend key's curve fails the probe:
	// the backend will not run ECDH for it.
	other, err := ecdh.P384().GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, err = NewBackendManifestKey(t.Context(), mk.ka, mk.callAttrs(), other.PublicKey(), measuredCustody(other.PublicKey()))
	require.Error(t, err, "a public key of another curve than the backend key is refused")

	// A backend that fails is reported.
	tb, attrs, pub := newTestBackend(t, elliptic.P256())
	bk, err := NewBackendManifestKey(t.Context(), tb, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	tb.fail.Store(true)
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: bk})
	require.ErrorIs(t, err, errBroken)
}

var errBroken = errors.New("backend unavailable")

type brokenKey struct{}

func (brokenKey) privateKey(context.Context) (hpke.PrivateKey, error) { return nil, errBroken }
func (brokenKey) Destroy(context.Context) error                       { return errBroken }
func (brokenKey) sealed()                                             {}

func TestUnwrapBinding(t *testing.T) {
	mk, _, _ := backendKey(t, elliptic.P256())
	p, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	ctx := t.Context()

	wk, err := p.WrapObjectKey("tenant-a/obj", []byte("object key"))
	require.NoError(t, err)
	ws, err := p.WrapBlockSeed("tenant-a/obj", 1, []byte("seed"))
	require.NoError(t, err)

	_, err = p.UnwrapObjectKey(ctx, "tenant-b/obj", wk)
	require.ErrorIs(t, err, ErrUnwrap, "another object's key is refused")
	_, err = p.UnwrapBlockSeed(ctx, "tenant-a/obj", 2, ws)
	require.ErrorIs(t, err, ErrUnwrap, "another block's seed is refused")
	_, err = p.UnwrapBlockSeed(ctx, "tenant-a/obj", 0, wk)
	require.ErrorIs(t, err, ErrUnwrap, "an object key does not open as a seed")
	_, err = p.UnwrapObjectKey(ctx, "tenant-a/obj", ws)
	require.ErrorIs(t, err, ErrUnwrap, "a seed does not open as an object key")
	tampered := bytes.Clone(wk)
	tampered[len(tampered)-1] ^= 1
	_, err = p.UnwrapObjectKey(ctx, "tenant-a/obj", tampered)
	require.ErrorIs(t, err, ErrUnwrap)
	_, err = p.UnwrapObjectKey(ctx, "tenant-a/obj", wk[:10])
	require.ErrorIs(t, err, ErrUnwrap)

	// A key wrapped under another manifest key does not open.
	mk2, _, _ := backendKey(t, elliptic.P256())
	p2, err := New(ctx, Config{Suite: suiteP256, ManifestKey: mk2})
	require.NoError(t, err)
	_, err = p2.UnwrapObjectKey(ctx, "tenant-a/obj", wk)
	require.ErrorIs(t, err, ErrUnwrap)

	got, err := p.UnwrapObjectKey(ctx, "tenant-a/obj", wk)
	require.NoError(t, err)
	require.Equal(t, []byte("object key"), got)

	for _, f := range []func() error{
		func() error { _, err := p.WrapObjectKey("", []byte("k")); return err },
		func() error { _, err := p.WrapObjectKey("o", nil); return err },
		func() error { _, err := p.WrapBlockSeed("", 0, []byte("s")); return err },
		func() error { _, err := p.UnwrapObjectKey(ctx, "", wk); return err },
		func() error { _, err := p.UnwrapBlockSeed(ctx, "o", 0, nil); return err },
	} {
		require.ErrorIs(t, f(), ErrInvalidInput)
	}
}

func TestUnwrapBackendFailure(t *testing.T) {
	tb, attrs, pub := newTestBackend(t, elliptic.P256())
	mk, err := NewBackendManifestKey(t.Context(), tb, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	wk, err := p.WrapObjectKey(objectIDTest, []byte("k"))
	require.NoError(t, err)
	tb.fail.Store(true)
	_, err = p.UnwrapObjectKey(t.Context(), objectIDTest, wk)
	require.ErrorIs(t, err, errBroken)
}

func TestShredDestroyFailure(t *testing.T) {
	mk, _, _ := backendKey(t, elliptic.P256())
	pq := newPQKey(t)
	pq.failOnce = errBroken
	hk, err := NewHybridManifestKey(pq, mk)
	require.NoError(t, err)
	p, err := New(t.Context(), Config{Suite: suiteHybrid, ManifestKey: hk})
	require.NoError(t, err)
	m := disperse(t, p, objectIDTest, []byte("object"))

	err = p.Shred(t.Context())
	require.ErrorIs(t, err, errBroken, "the backend failure is reported")
	_, err = reassemble(t.Context(), p, m)
	require.ErrorIs(t, err, ErrShredded, "the provider refuses after a failed shred")

	require.NoError(t, p.Shred(t.Context()), "a later Shred retries the destroy")
	require.Equal(t, 1, pq.destroyed)
}

func TestConcurrentUnwrapAndShred(t *testing.T) {
	mk, _, _ := backendKey(t, elliptic.P256())
	p, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	wk, err := p.WrapObjectKey(objectIDTest, []byte("object key"))
	require.NoError(t, err)

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 32 {
		wg.Go(func() {
			got, err := p.UnwrapObjectKey(t.Context(), objectIDTest, wk)
			switch {
			case errors.Is(err, ErrShredded):
			case err != nil:
				errs <- fmt.Errorf("unwrap %d: %w", i, err)
			case !bytes.Equal(got, []byte("object key")):
				errs <- fmt.Errorf("unwrap %d: wrong key", i)
			}
		})
	}
	wg.Go(func() {
		if err := p.Shred(t.Context()); err != nil {
			errs <- err
		}
	})
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	_, err = p.UnwrapObjectKey(t.Context(), objectIDTest, wk)
	require.ErrorIs(t, err, ErrShredded)
}

func TestManifestKeyPublicHalfBound(t *testing.T) {
	mk, ka, attrs := backendKey(t, elliptic.P256())

	// A public half of the right curve that is not the backend key's is
	// refused: nothing would ever be wrapped to a key the backend holds.
	other, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, err = NewBackendManifestKey(t.Context(), ka, attrs, other.PublicKey(), measuredCustody(other.PublicKey()))
	require.ErrorIs(t, err, ErrManifestKeyMismatch)

	// New's self-test refuses a key whose public half does not open through
	// the backend, even when it was not built by NewBackendManifestKey.
	forgedID := classicalKeyID(other.PublicKey())
	forged := &BackendManifestKey{ka: ka, attrs: *attrs, pub: other.PublicKey(), id: forgedID, entry: registerKey(forgedID)}
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: forged})
	require.ErrorIs(t, err, ErrManifestKeyMismatch)

	// An ML-KEM key whose encapsulator is another key's is refused too.
	pq := newPQKey(t)
	foreign, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	pq.ek = foreign.Encapsulator()
	mk2, _, _ := backendKey(t, elliptic.P256())
	hk, err := NewHybridManifestKey(pq, mk2)
	require.NoError(t, err)
	_, err = New(t.Context(), Config{Suite: suiteHybrid, ManifestKey: hk})
	require.ErrorIs(t, err, ErrManifestKeyMismatch)

	// The matching key passes.
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
}

func TestManifestKeyHardwareRequired(t *testing.T) {
	soft, attrs, pub := softwareKey(t, elliptic.P256())
	_, err := NewBackendManifestKey(t.Context(), soft, attrs, pub, measuredCustody(pub))
	require.ErrorIs(t, err, ErrNotHardwareBacked, "a software backend is refused")

	exportable := *attrs
	exportable.Exportable = true
	_, err = NewBackendManifestKey(t.Context(), hardwareBackend{soft}, &exportable, pub, measuredCustody(pub))
	require.ErrorIs(t, err, ErrManifestKeyExportable, "a key marked exportable is refused")

	_, err = NewBackendManifestKey(t.Context(), hardwareBackend{soft}, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)

	mk, _, _ := backendKey(t, elliptic.P256())
	pq := newPQKey(t)
	pq.software = true
	_, err = NewHybridManifestKey(pq, mk)
	require.ErrorIs(t, err, ErrNotHardwareBacked, "a software ML-KEM key is refused")
}

func TestClassicalKeyServesOneRole(t *testing.T) {
	direct, _, _ := backendKey(t, elliptic.P256())
	_, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: direct})
	require.NoError(t, err)
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: direct})
	require.NoError(t, err, "a classical key may back several classical providers")
	_, err = NewHybridManifestKey(newPQKey(t), direct)
	require.ErrorIs(t, err, ErrManifestKeyShared, "a key used directly is not a hybrid half")

	half, _, _ := backendKey(t, elliptic.P256())
	hk, err := NewHybridManifestKey(newPQKey(t), half)
	require.NoError(t, err)
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: half})
	require.ErrorIs(t, err, ErrManifestKeyShared, "a hybrid half is not used directly")
	_, err = NewHybridManifestKey(newPQKey(t), half)
	require.ErrorIs(t, err, ErrManifestKeyShared, "a hybrid half serves one hybrid key")
	_, err = New(t.Context(), Config{Suite: suiteHybrid, ManifestKey: hk})
	require.NoError(t, err)

	// The role belongs to the backend key, not the struct: a second struct
	// for the same key does not get around it.
	directAgain, err := NewBackendManifestKey(t.Context(), direct.ka, direct.callAttrs(), direct.pub, measuredCustody(direct.pub))
	require.NoError(t, err)
	_, err = NewHybridManifestKey(newPQKey(t), directAgain)
	require.ErrorIs(t, err, ErrManifestKeyShared, "a second struct of a direct key is not a hybrid half")
	halfAgain, err := NewBackendManifestKey(t.Context(), half.ka, half.callAttrs(), half.pub, measuredCustody(half.pub))
	require.NoError(t, err)
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: halfAgain})
	require.ErrorIs(t, err, ErrManifestKeyShared, "a second struct of a hybrid half is not used directly")
	_, err = NewHybridManifestKey(newPQKey(t), halfAgain)
	require.ErrorIs(t, err, ErrManifestKeyShared)

	// An ML-KEM key serves one hybrid key; a refused claim releases it.
	pq := newPQKey(t)
	_, err = NewHybridManifestKey(pq, halfAgain)
	require.ErrorIs(t, err, ErrManifestKeyShared)
	other, _, _ := backendKey(t, elliptic.P256())
	_, err = NewHybridManifestKey(pq, other)
	require.NoError(t, err, "a claim refused for its classical half leaves the ML-KEM half free")
	another, _, _ := backendKey(t, elliptic.P256())
	_, err = NewHybridManifestKey(pq, another)
	require.ErrorIs(t, err, ErrManifestKeyShared, "an ML-KEM half serves one hybrid key")
}

func TestShredHonoursContext(t *testing.T) {
	bk, attrs, pub := newTestBackend(t, elliptic.P256())
	mk, err := NewBackendManifestKey(t.Context(), bk, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	wk, err := p.WrapObjectKey(objectIDTest, []byte("object key"))
	require.NoError(t, err)

	bk.block.Store(true)
	done := make(chan error, 1)
	go func() {
		_, err := p.UnwrapObjectKey(t.Context(), objectIDTest, wk)
		done <- err
	}()
	<-bk.entered

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	err = p.Shred(ctx)
	require.ErrorIs(t, err, ErrShredInterrupted, "a stuck backend call does not hold Shred past its context")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Zero(t, bk.deletes.Load(), "the key is not destroyed under an unwrap in flight")

	// New operations are refused at once while the backend call is stuck.
	_, err = p.UnwrapObjectKey(t.Context(), objectIDTest, wk)
	require.ErrorIs(t, err, ErrShredded)
	_, err = p.WrapObjectKey(objectIDTest, []byte("k"))
	require.ErrorIs(t, err, ErrShredded)

	close(bk.release)
	require.NoError(t, <-done, "the unwrap in flight completes")
	require.NoError(t, p.Shred(t.Context()), "a later Shred destroys the key")
	require.Equal(t, int32(1), bk.deletes.Load())
}

func TestErrorsCarryNoObjectID(t *testing.T) {
	tb, attrs, pub := newTestBackend(t, elliptic.P256())
	mk, err := NewBackendManifestKey(t.Context(), tb, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	wk, err := p.WrapObjectKey(objectIDTest, []byte("k"))
	require.NoError(t, err)

	_, err = p.UnwrapObjectKey(t.Context(), objectIDTest+"-other", wk)
	require.ErrorIs(t, err, ErrUnwrap)
	require.False(t, strings.Contains(err.Error(), objectIDTest), "unwrap error names no object: %v", err)

	tb.fail.Store(true)
	_, err = p.UnwrapBlockSeed(t.Context(), objectIDTest, 3, wk)
	require.ErrorIs(t, err, errBroken)
	require.False(t, strings.Contains(err.Error(), objectIDTest), "backend error names no object: %v", err)
}

func TestSharedKeyShredRefusesEveryProvider(t *testing.T) {
	tb, attrs, pub := newTestBackend(t, elliptic.P256())
	mk, err := NewBackendManifestKey(t.Context(), tb, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	// A second struct for the same backend key shares its shred state.
	mk2, err := NewBackendManifestKey(t.Context(), tb, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	pa, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	pb, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	pc, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk2})
	require.NoError(t, err)
	wk, err := pb.WrapObjectKey(objectIDTest, []byte("k"))
	require.NoError(t, err)

	require.NoError(t, pa.Shred(t.Context()))
	for _, p := range []*Provider{pb, pc} {
		_, err = p.WrapObjectKey(objectIDTest, []byte("k"))
		require.ErrorIs(t, err, ErrShredded, "a sibling provider wraps nothing to the destroyed key")
		_, err = p.WrapBlockSeed(objectIDTest, 1, []byte("s"))
		require.ErrorIs(t, err, ErrShredded)
		_, err = p.UnwrapObjectKey(t.Context(), objectIDTest, wk)
		require.ErrorIs(t, err, ErrShredded)
		require.NoError(t, p.Shred(t.Context()), "a sibling's Shred sees the key destroyed")
	}
	require.NoError(t, mk2.Destroy(t.Context()))
	require.Equal(t, int32(1), tb.deletes.Load(), "the key is deleted once")
	_, err = New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk2})
	require.ErrorIs(t, err, ErrShredded, "no provider is built over a shredded key")

	// The same holds for providers sharing a hybrid key.
	half, _, _ := backendKey(t, elliptic.P256())
	hk, err := NewHybridManifestKey(newPQKey(t), half)
	require.NoError(t, err)
	ha, err := New(t.Context(), Config{Suite: suiteHybrid, ManifestKey: hk})
	require.NoError(t, err)
	hb, err := New(t.Context(), Config{Suite: suiteHybrid, ManifestKey: hk})
	require.NoError(t, err)
	require.NoError(t, ha.Shred(t.Context()))
	_, err = hb.WrapObjectKey(objectIDTest, []byte("k"))
	require.ErrorIs(t, err, ErrShredded)
	require.NoError(t, hb.Shred(t.Context()))
}

func TestHybridHalfNotDestroyedAlone(t *testing.T) {
	half, _, _ := backendKey(t, elliptic.P256())
	hk, err := NewHybridManifestKey(newPQKey(t), half)
	require.NoError(t, err)
	p, err := New(t.Context(), Config{Suite: suiteHybrid, ManifestKey: hk})
	require.NoError(t, err)
	err = half.Destroy(t.Context())
	require.ErrorIs(t, err, ErrManifestKeyShared, "a hybrid half is destroyed only through its hybrid key")
	_, err = p.WrapObjectKey(objectIDTest, []byte("k"))
	require.NoError(t, err, "the hybrid key still opens")
	_, err = NewBackendManifestKey(t.Context(), half.ka, half.callAttrs(), half.pub, measuredCustody(half.pub))
	require.NoError(t, err, "the half is still in its backend")
}
