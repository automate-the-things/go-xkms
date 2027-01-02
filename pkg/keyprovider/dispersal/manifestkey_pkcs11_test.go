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

//go:build pkcs11

package dispersal

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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

// softHSMKey opens a fresh SoftHSM token through the PKCS#11 backend and
// generates a P-256 key in it. It returns the backend, the key's attributes
// and its public half; the private half stays in the token.
func softHSMKey(t *testing.T, label string) (*pkcs11.Backend, *types.KeyAttributes, *ecdh.PublicKey) {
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

	attrs := &types.KeyAttributes{
		CN:            label + "-p256",
		KeyType:       backend.KEY_TYPE_TLS,
		StoreType:     backend.STORE_PKCS11,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err = b.GenerateECDSAWithCurve(attrs, elliptic.P256())
	require.NoError(t, err)
	der, err := b.GetPublicKeyBytes(attrs)
	require.NoError(t, err)
	parsed, err := x509.ParsePKIXPublicKey(der)
	require.NoError(t, err)
	pub, err := parsed.(*ecdsa.PublicKey).ECDH()
	require.NoError(t, err)
	return b, attrs, pub
}

// TestTokenObjectUnreadableAfterShred: an object dispersed under a manifest
// key in the token reads back through a provider built anew over the same
// token key, and after the manifest key is destroyed the token no longer
// holds it and the object reads through no provider.
func TestTokenObjectUnreadableAfterShred(t *testing.T) {
	ctx := t.Context()
	b, attrs, pub := softHSMKey(t, "dispersal-shred")
	ka := siliconToken{b}

	mk, err := NewBackendManifestKey(ctx, ka, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p, err := New(ctx, Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	data := []byte("a dispersed object spanning several blocks of the object store")
	m := disperse(t, p, objectIDTest, data)
	require.Greater(t, len(m.blocks), 2)

	reopened, err := NewBackendManifestKey(ctx, ka, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p2, err := New(ctx, Config{Suite: suiteP256, ManifestKey: reopened})
	require.NoError(t, err)
	got, err := reassemble(ctx, p2, m)
	require.NoError(t, err)
	require.Equal(t, data, got)

	require.NoError(t, p.Shred(ctx))

	_, err = reassemble(ctx, p, m)
	require.ErrorIs(t, err, ErrShredded)
	_, err = reassemble(ctx, p2, m)
	require.ErrorIs(t, err, ErrShredded, "a shred through one provider refuses every provider over the key")
	_, err = b.KeyCustody(ctx, attrs)
	require.Error(t, err, "the shredded manifest key is gone from the token")
	_, err = NewBackendManifestKey(ctx, ka, attrs, pub, measuredCustody(pub))
	require.Error(t, err, "no manifest key opens over the destroyed token key")
}

// TestTokenWrapUsesConfiguredSuite: the provider wraps with the suite it is
// configured with; a wrap made under one AEAD does not open under another
// over the same token key, and a suite whose KEM is not the key's is refused.
func TestTokenWrapUsesConfiguredSuite(t *testing.T) {
	const (
		suiteChaCha = "DHKEM-P-256/HKDF-SHA-256/ChaCha20-Poly1305"
		suiteP384   = "DHKEM-P-384/HKDF-SHA-256/AES-256-GCM"
	)
	ctx := t.Context()
	b, attrs, pub := softHSMKey(t, "dispersal-suite")
	ka := siliconToken{b}

	newProvider := func(suite string) (*Provider, error) {
		mk, err := NewBackendManifestKey(ctx, ka, attrs, pub, measuredCustody(pub))
		require.NoError(t, err)
		return New(ctx, Config{Suite: suite, ManifestKey: mk})
	}
	gcm, err := newProvider(suiteP256)
	require.NoError(t, err)
	require.Equal(t, suiteP256, gcm.Suite().String())
	chacha, err := newProvider(suiteChaCha)
	require.NoError(t, err)
	require.Equal(t, suiteChaCha, chacha.Suite().String())

	secret := []byte("object key material, 32 bytes!!")
	wrapped, err := gcm.WrapObjectKey(objectIDTest, secret)
	require.NoError(t, err)
	got, err := gcm.UnwrapObjectKey(ctx, objectIDTest, wrapped)
	require.NoError(t, err)
	require.Equal(t, secret, got)
	_, err = chacha.UnwrapObjectKey(ctx, objectIDTest, wrapped)
	require.ErrorIs(t, err, ErrUnwrap, "a wrap under AES-256-GCM does not open under ChaCha20-Poly1305")

	_, err = newProvider(suiteP384)
	require.ErrorIs(t, err, ErrSuiteMismatch)
}

// TestTokenHybridPolicy: under the hybrid policy a classical suite is
// refused, and a hybrid manifest key (the classical half in the token, an
// ML-KEM half) disperses an object that is unreadable once the key is
// destroyed, both halves included.
func TestTokenHybridPolicy(t *testing.T) {
	ctx := t.Context()
	b, attrs, pub := softHSMKey(t, "dispersal-hybrid")
	classical, err := NewBackendManifestKey(ctx, siliconToken{b}, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)

	_, err = New(ctx, Config{Suite: suiteP256, RequireHybrid: true, ManifestKey: classical})
	require.ErrorIs(t, err, ErrHybridRequired)

	pq := newPQKey(t)
	hk, err := NewHybridManifestKey(pq, classical)
	require.NoError(t, err)
	p, err := New(ctx, Config{Suite: suiteHybrid, RequireHybrid: true, ManifestKey: hk})
	require.NoError(t, err)
	require.True(t, p.Suite().Hybrid())

	data := []byte("a hybrid-wrapped object dispersed over the object store")
	m := disperse(t, p, objectIDTest, data)
	got, err := reassemble(ctx, p, m)
	require.NoError(t, err)
	require.Equal(t, data, got)

	require.NoError(t, p.Shred(ctx))
	_, err = reassemble(ctx, p, m)
	require.ErrorIs(t, err, ErrShredded)
	require.Equal(t, 1, pq.destroyed, "the ML-KEM half is destroyed")
	_, err = b.KeyCustody(ctx, attrs)
	require.Error(t, err, "the classical half is gone from the token")
}

// TestSoftwareTokenRefused is the second finding of #3119: a PKCS#11
// backend reports itself hardware-backed for every module and a SoftHSM key
// carries the four sealing attributes, yet the key lives in software. The
// provider refuses it as not hardware-backed.
func TestSoftwareTokenRefused(t *testing.T) {
	b, attrs, pub := softHSMKey(t, "dispersal-softhsm")
	require.True(t, b.Capabilities().HardwareBacked, "the backend's capabilities do not tell SoftHSM apart")

	custody, err := b.KeyCustody(t.Context(), attrs)
	require.NoError(t, err)
	require.Equal(t, types.StorageSoftware, custody.StorageClass)
	require.Equal(t, types.KeyNonExportable, custody.Exportability)

	mk, err := NewBackendManifestKey(t.Context(), b, attrs, pub, measuredCustody(pub))
	require.ErrorIs(t, err, ErrNotHardwareBacked)
	require.Nil(t, mk)
}
