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

package signing_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/signing"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// keyHandle is the handle of a software backend key that reads the key from
// the backend at every signature, as a server's key handle does. The signer the
// backend itself returns holds the key and outlives its deletion.
type keyHandle struct {
	backend *software.SoftwareBackend
	attrs   *types.KeyAttributes
	public  crypto.PublicKey
	calls   int
}

func (h *keyHandle) Public() crypto.PublicKey { return h.public }

func (h *keyHandle) Sign(random io.Reader, input []byte, opts crypto.SignerOpts) ([]byte, error) {
	h.calls++
	signer, err := h.backend.Signer(context.Background(), h.attrs)
	if err != nil {
		return nil, err
	}
	return signer.Sign(random, input, opts)
}

func (h *keyHandle) delete(t *testing.T) {
	t.Helper()
	require.NoError(t, h.backend.DeleteKey(context.Background(), h.attrs))
}

func newKeyHandle(t *testing.T, attrs types.KeyAttributes) *keyHandle {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	b, ok := provider.(*software.SoftwareBackend)
	require.True(t, ok)
	t.Cleanup(func() { _ = b.Close() })
	attrs.CN = "hybrid"
	attrs.KeyType = types.KeyTypeSigning
	attrs.StoreType = types.StoreSoftware
	_, err = b.GenerateKey(context.Background(), &attrs)
	require.NoError(t, err)
	signer, err := b.Signer(context.Background(), &attrs)
	require.NoError(t, err)
	return &keyHandle{backend: b, attrs: &attrs, public: signer.Public()}
}

func newRSAHandle(t *testing.T) *keyHandle {
	t.Helper()
	return newKeyHandle(t, types.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 2048}})
}

func newECDSAHandle(t *testing.T) *keyHandle {
	t.Helper()
	return newKeyHandle(t, types.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()}})
}

func newEd25519Handle(t *testing.T) *keyHandle {
	t.Helper()
	return newKeyHandle(t, types.KeyAttributes{KeyAlgorithm: x509.Ed25519})
}

func newMLDSA65Handle(t *testing.T) *keyHandle {
	t.Helper()
	return newKeyHandle(t, types.KeyAttributes{QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65}})
}

func newHybrid(t *testing.T, classical, mldsaKey crypto.Signer) (*signing.HybridSigner, signing.HybridPublicKey) {
	t.Helper()
	signer, err := signing.NewHybridSigner(classical, mldsaKey)
	require.NoError(t, err)
	pub, ok := signer.Public().(signing.HybridPublicKey)
	require.True(t, ok)
	return signer, pub
}

// signedHybrid is a hybrid signature by an ECDSA and an ML-DSA key, with all
// that verifies it.
type signedHybrid struct {
	pub     signing.HybridPublicKey
	message []byte
	opts    *signing.HybridOptions
	sig     []byte
	halves  *signing.HybridSignature
}

func newSignedHybrid(t *testing.T) *signedHybrid {
	t.Helper()
	signer, pub := newHybrid(t, newECDSAHandle(t), newMLDSA65Handle(t))
	s := &signedHybrid{
		pub:     pub,
		message: []byte("the whole message"),
		opts:    &signing.HybridOptions{Hash: crypto.SHA384, Context: "go-xkms test"},
	}
	var err error
	s.sig, err = signer.Sign(rand.Reader, s.message, s.opts)
	require.NoError(t, err)
	require.NoError(t, s.verify(s.sig))
	s.halves, err = signing.ParseHybridSignature(s.sig)
	require.NoError(t, err)
	return s
}

func (s *signedHybrid) verify(sig []byte) error {
	return signing.VerifyHybrid(s.pub, s.message, sig, s.opts)
}

// rawHybrid writes the marshalled form without the checks of Marshal.
func rawHybrid(halves ...[]byte) []byte {
	var out []byte
	for _, half := range halves {
		out = binary.BigEndian.AppendUint32(out, uint32(len(half)))
		out = append(out, half...)
	}
	return out
}

// flipped returns b with one bit of its middle byte changed.
func flipped(b []byte) []byte {
	out := slices.Clone(b)
	out[len(out)/2] ^= 1
	return out
}

// TestHybridSigner_SignVerify: every classical key kind signs with an ML-DSA
// key, both from a software backend, and each half is the plain signature of
// its algorithm over the message.
func TestHybridSigner_SignVerify(t *testing.T) {
	message := []byte("the whole message")
	digest256 := sha256.Sum256(message)
	digest384 := sha512.Sum384(message)
	mldsaKey := newMLDSA65Handle(t)
	rsaKey := newRSAHandle(t)

	for _, tc := range []struct {
		name      string
		classical *keyHandle
		opts      signing.HybridOptions
		verify    func(t *testing.T, pub crypto.PublicKey, sig []byte)
	}{
		{"RSA PKCS#1 v1.5", rsaKey, signing.HybridOptions{Hash: crypto.SHA256}, func(t *testing.T, pub crypto.PublicKey, sig []byte) {
			require.NoError(t, rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, digest256[:], sig))
		}},
		{"RSA-PSS", rsaKey, signing.HybridOptions{Hash: crypto.SHA256, PSS: &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}}, func(t *testing.T, pub crypto.PublicKey, sig []byte) {
			require.NoError(t, rsa.VerifyPSS(pub.(*rsa.PublicKey), crypto.SHA256, digest256[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}))
		}},
		{"ECDSA", newECDSAHandle(t), signing.HybridOptions{Hash: crypto.SHA384}, func(t *testing.T, pub crypto.PublicKey, sig []byte) {
			require.True(t, ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest384[:], sig))
		}},
		{"Ed25519", newEd25519Handle(t), signing.HybridOptions{}, func(t *testing.T, pub crypto.PublicKey, sig []byte) {
			require.True(t, ed25519.Verify(pub.(ed25519.PublicKey), message, sig))
		}},
	} {
		for _, mldsaContext := range []string{"", "go-xkms test"} {
			t.Run(tc.name+"/context="+mldsaContext, func(t *testing.T) {
				signer, pub := newHybrid(t, tc.classical, mldsaKey)
				opts := tc.opts
				opts.Context = mldsaContext
				require.Zero(t, opts.HashFunc(), "the signer is given the message")

				sig, err := signer.Sign(rand.Reader, message, &opts)
				require.NoError(t, err)
				require.NoError(t, signing.VerifyHybrid(pub, message, sig, &opts))
				require.ErrorIs(t, signing.VerifyHybrid(pub, []byte("another message"), sig, &opts), signing.ErrVerificationFailed)

				halves, err := signing.ParseHybridSignature(sig)
				require.NoError(t, err)
				tc.verify(t, pub.Classical, halves.Classical)
				require.NoError(t, signing.VerifyMLDSA(pub.MLDSA, message, halves.MLDSA, mldsaContext))

				marshalled, err := halves.Marshal()
				require.NoError(t, err)
				require.Equal(t, rawHybrid(halves.Classical, halves.MLDSA), marshalled)
				require.Equal(t, sig, marshalled)
			})
		}
	}
}

// inputHandle records what its key is asked to sign.
type inputHandle struct {
	*keyHandle
	input []byte
}

func (h *inputHandle) Sign(random io.Reader, input []byte, opts crypto.SignerOpts) ([]byte, error) {
	h.input = slices.Clone(input)
	return h.keyHandle.Sign(random, input, opts)
}

var errDigestRefused = errors.New("the key hashes the message itself")

// messageHandle is the handle of a key that hashes the message itself, as a
// phone key does: it signs a message and refuses a digest.
type messageHandle struct {
	*keyHandle
	message []byte
}

func (h *messageHandle) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errDigestRefused
}

func (h *messageHandle) SignMessage(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	h.message = slices.Clone(message)
	return crypto.SignMessage(h.keyHandle, random, message, opts)
}

// TestHybridSigner_MessageOrDigest: a classical handle that takes messages is
// given the whole message, and every other one the digest the options name.
func TestHybridSigner_MessageOrDigest(t *testing.T) {
	message := []byte("the whole message")
	digest := sha256.Sum256(message)
	mldsaKey, rsaKey, ecdsaKey := newMLDSA65Handle(t), newRSAHandle(t), newECDSAHandle(t)
	for _, tc := range []struct {
		name string
		key  *keyHandle
		pss  *rsa.PSSOptions
	}{
		{"RSA PKCS#1 v1.5", rsaKey, nil},
		{"RSA-PSS", rsaKey, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}},
		{"ECDSA", ecdsaKey, nil},
	} {
		opts := &signing.HybridOptions{Hash: crypto.SHA256, PSS: tc.pss}
		t.Run(tc.name+"/message", func(t *testing.T) {
			handle := &messageHandle{keyHandle: tc.key}
			signer, pub := newHybrid(t, handle, mldsaKey)
			sig, err := signer.Sign(rand.Reader, message, opts)
			require.NoError(t, err)
			require.Equal(t, message, handle.message)
			require.NoError(t, signing.VerifyHybrid(pub, message, sig, opts))
		})
		t.Run(tc.name+"/digest", func(t *testing.T) {
			handle := &inputHandle{keyHandle: tc.key}
			signer, pub := newHybrid(t, handle, mldsaKey)
			sig, err := signer.Sign(rand.Reader, message, opts)
			require.NoError(t, err)
			require.Equal(t, digest[:], handle.input)
			require.NoError(t, signing.VerifyHybrid(pub, message, sig, opts))
		})
	}
}

// TestHybridSigner_FailsWhole: a key deleted from its backend fails the
// signature, whichever half it is, and nothing of the other half is returned.
func TestHybridSigner_FailsWhole(t *testing.T) {
	for _, tc := range []struct {
		name string
		half string
		lost func(classical, mldsaKey *keyHandle) *keyHandle
	}{
		{"classical key deleted", "classical half", func(classical, _ *keyHandle) *keyHandle { return classical }},
		{"ML-DSA key deleted", "ML-DSA half", func(_, mldsaKey *keyHandle) *keyHandle { return mldsaKey }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			classical, mldsaKey := newECDSAHandle(t), newMLDSA65Handle(t)
			signer, _ := newHybrid(t, classical, mldsaKey)
			opts := &signing.HybridOptions{Hash: crypto.SHA384}
			_, err := signer.Sign(rand.Reader, []byte("message"), opts)
			require.NoError(t, err)

			tc.lost(classical, mldsaKey).delete(t)
			sig, err := signer.Sign(rand.Reader, []byte("message"), opts)
			require.ErrorIs(t, err, signing.ErrSigningFailed)
			require.ErrorIs(t, err, backend.ErrKeyNotFound)
			require.ErrorContains(t, err, tc.half)
			require.Nil(t, sig)
		})
	}
}

// emptySigner is a key handle that returns no signature and no error.
type emptySigner struct{ *keyHandle }

func (emptySigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return nil, nil }

// TestHybridSigner_RefusesEmptyHalf: a handle that returns an empty signature
// without an error fails the signature.
func TestHybridSigner_RefusesEmptyHalf(t *testing.T) {
	signer, _ := newHybrid(t, newECDSAHandle(t), emptySigner{newMLDSA65Handle(t)})
	sig, err := signer.Sign(rand.Reader, []byte("message"), &signing.HybridOptions{Hash: crypto.SHA384})
	require.ErrorIs(t, err, signing.ErrSigningFailed)
	require.ErrorContains(t, err, "ML-DSA half")
	require.Nil(t, sig)
}

// TestHybrid_RefusesOptions: options that do not fit the classical key, or
// that ML-DSA does not allow, are refused by Sign before either key signs, and
// by VerifyHybrid.
func TestHybrid_RefusesOptions(t *testing.T) {
	rsaKey, ecdsaKey, ed25519Key, mldsaKey := newRSAHandle(t), newECDSAHandle(t), newEd25519Handle(t), newMLDSA65Handle(t)
	pss := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
	// A 2048-bit modulus encodes 256 bytes: the hash, the salt and two more.
	const longestSalt = 256 - sha256.Size - 2
	salted := func(length int) *signing.HybridOptions {
		return &signing.HybridOptions{Hash: crypto.SHA256, PSS: &rsa.PSSOptions{SaltLength: length}}
	}
	for _, tc := range []struct {
		name      string
		classical *keyHandle
		opts      *signing.HybridOptions
		want      error
	}{
		{"no options", ecdsaKey, nil, signing.ErrInvalidSignerOpts},
		{"RSA without a hash", rsaKey, &signing.HybridOptions{}, signing.ErrInvalidHashFunction},
		{"RSA with SHA-1", rsaKey, &signing.HybridOptions{Hash: crypto.SHA1}, signing.ErrInvalidHashFunction},
		{"RSA-PSS with two hashes", rsaKey, &signing.HybridOptions{Hash: crypto.SHA256, PSS: &rsa.PSSOptions{Hash: crypto.SHA384}}, signing.ErrInvalidSignerOpts},
		{"RSA-PSS with a salt length below the sentinels", rsaKey, salted(-2), signing.ErrInvalidSignerOpts},
		{"RSA-PSS with a salt one byte too long", rsaKey, salted(longestSalt + 1), signing.ErrInvalidSignerOpts},
		{"ECDSA without a hash", ecdsaKey, &signing.HybridOptions{}, signing.ErrInvalidHashFunction},
		{"ECDSA with PSS", ecdsaKey, &signing.HybridOptions{Hash: crypto.SHA384, PSS: pss}, signing.ErrInvalidSignerOpts},
		{"Ed25519 with a hash", ed25519Key, &signing.HybridOptions{Hash: crypto.SHA512}, signing.ErrInvalidHashFunction},
		{"Ed25519 with PSS", ed25519Key, &signing.HybridOptions{PSS: pss}, signing.ErrInvalidSignerOpts},
		{"context over 255 bytes", ed25519Key, &signing.HybridOptions{Context: strings.Repeat("c", 256)}, signing.ErrInvalidSignerOpts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, pub := newHybrid(t, tc.classical, mldsaKey)
			sig, err := signer.Sign(rand.Reader, []byte("message"), tc.opts)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, sig)
			require.ErrorIs(t, signing.VerifyHybrid(pub, []byte("message"), rawHybrid([]byte{1}, []byte{1}), tc.opts), tc.want)
		})
	}

	signer, _ := newHybrid(t, ecdsaKey, mldsaKey)
	for name, opts := range map[string]crypto.SignerOpts{"nil": nil, "a hash": crypto.SHA384} {
		_, err := signer.Sign(rand.Reader, []byte("message"), opts)
		require.ErrorIs(t, err, signing.ErrInvalidSignerOpts, name)
	}
	for _, key := range []*keyHandle{rsaKey, ecdsaKey, ed25519Key, mldsaKey} {
		require.Zero(t, key.calls, "%T was asked to sign", key.public)
	}

	rsaSigner, rsaPub := newHybrid(t, rsaKey, mldsaKey)
	for _, length := range []int{rsa.PSSSaltLengthEqualsHash, rsa.PSSSaltLengthAuto, 1, longestSalt} {
		sig, err := rsaSigner.Sign(rand.Reader, []byte("message"), salted(length))
		require.NoError(t, err, "salt length %d", length)
		require.NoError(t, signing.VerifyHybrid(rsaPub, []byte("message"), sig, salted(length)), "salt length %d", length)
	}

	longest := &signing.HybridOptions{Context: strings.Repeat("c", 255)}
	signer, pub := newHybrid(t, ed25519Key, mldsaKey)
	sig, err := signer.Sign(rand.Reader, []byte("message"), longest)
	require.NoError(t, err)
	require.NoError(t, signing.VerifyHybrid(pub, []byte("message"), sig, longest))
}

// TestVerifyHybrid_RefusesRemovedHalf: a signature with one half missing or
// empty does not verify, and is not written.
func TestVerifyHybrid_RefusesRemovedHalf(t *testing.T) {
	s := newSignedHybrid(t)
	for name, sig := range map[string][]byte{
		"nothing":               nil,
		"classical half only":   rawHybrid(s.halves.Classical),
		"ML-DSA half only":      rawHybrid(s.halves.MLDSA),
		"empty ML-DSA half":     rawHybrid(s.halves.Classical, nil),
		"empty classical half":  rawHybrid(nil, s.halves.MLDSA),
		"two empty halves":      rawHybrid(nil, nil),
		"bare classical":        s.halves.Classical,
		"cut in the ML-DSA":     s.sig[:len(s.sig)-1],
		"cut in a length":       s.sig[:4+len(s.halves.Classical)+3],
		"length beyond the end": {0xff, 0xff, 0xff, 0xff, 1},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, s.verify(sig), signing.ErrHybridSignatureMalformed)
			halves, err := signing.ParseHybridSignature(sig)
			require.ErrorIs(t, err, signing.ErrHybridSignatureMalformed)
			require.Nil(t, halves)
		})
	}
	for _, half := range []*signing.HybridSignature{
		{},
		{Classical: s.halves.Classical},
		{MLDSA: s.halves.MLDSA},
	} {
		_, err := half.Marshal()
		require.ErrorIs(t, err, signing.ErrHybridSignatureMalformed)
	}
}

// TestHybridSignature_MarshalChecksBeforeAllocating: a missing half is refused
// before the output, which would hold the other half, is allocated.
func TestHybridSignature_MarshalChecksBeforeAllocating(t *testing.T) {
	const size = 64 << 20
	half := &signing.HybridSignature{Classical: make([]byte, size)}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := half.Marshal()
	runtime.ReadMemStats(&after)
	require.ErrorIs(t, err, signing.ErrHybridSignatureMalformed)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(size/2))
}

// TestVerifyHybrid_RefusesAlteredHalf: one good half does not carry an altered
// other one, a half of another message, or the two in each other's place.
func TestVerifyHybrid_RefusesAlteredHalf(t *testing.T) {
	s := newSignedHybrid(t)
	other := newSignedHybrid(t)
	for _, tc := range []struct {
		name string
		half string
		sig  []byte
	}{
		{"classical altered", "classical half", rawHybrid(flipped(s.halves.Classical), s.halves.MLDSA)},
		{"ML-DSA altered", "ML-DSA half", rawHybrid(s.halves.Classical, flipped(s.halves.MLDSA))},
		{"classical of another key", "classical half", rawHybrid(other.halves.Classical, s.halves.MLDSA)},
		{"ML-DSA of another key", "ML-DSA half", rawHybrid(s.halves.Classical, other.halves.MLDSA)},
		{"swapped", "classical half", rawHybrid(s.halves.MLDSA, s.halves.Classical)},
		{"classical twice", "ML-DSA half", rawHybrid(s.halves.Classical, s.halves.Classical)},
		{"ML-DSA twice", "classical half", rawHybrid(s.halves.MLDSA, s.halves.MLDSA)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := s.verify(tc.sig)
			require.ErrorIs(t, err, signing.ErrVerificationFailed)
			require.ErrorContains(t, err, tc.half)
		})
	}
}

// TestVerifyHybrid_RefusesTrailingBytes: nothing may follow the second half.
func TestVerifyHybrid_RefusesTrailingBytes(t *testing.T) {
	s := newSignedHybrid(t)
	for name, tail := range map[string][]byte{
		"one byte":     {0},
		"a third half": rawHybrid([]byte{1}),
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, s.verify(slices.Concat(s.sig, tail)), signing.ErrHybridSignatureMalformed)
		})
	}
}

// TestVerifyHybrid_RefusesAnotherContext: the ML-DSA half verifies only under
// the context it was made with.
func TestVerifyHybrid_RefusesAnotherContext(t *testing.T) {
	s := newSignedHybrid(t)
	for _, mldsaContext := range []string{"", "another context"} {
		err := signing.VerifyHybrid(s.pub, s.message, s.sig, &signing.HybridOptions{Hash: s.opts.Hash, Context: mldsaContext})
		require.ErrorIs(t, err, signing.ErrVerificationFailed)
		require.ErrorContains(t, err, "ML-DSA half")
	}
}

// TestNewHybridSigner_RefusesWrongPair: a signer is made of one classical and
// one ML-DSA handle in that order, and VerifyHybrid takes no other pair.
func TestNewHybridSigner_RefusesWrongPair(t *testing.T) {
	ecdsaKey, mldsaKey := newECDSAHandle(t), newMLDSA65Handle(t)
	for _, tc := range []struct {
		name                string
		classical, mldsaKey crypto.Signer
	}{
		{"no classical handle", nil, mldsaKey},
		{"no ML-DSA handle", ecdsaKey, nil},
		{"no handle", nil, nil},
		{"nil classical pointer", (*keyHandle)(nil), mldsaKey},
		{"nil ML-DSA pointer", ecdsaKey, (*keyHandle)(nil)},
		{"nil classical key bytes", ed25519.PrivateKey(nil), mldsaKey},
		{"two classical keys", ecdsaKey, newEd25519Handle(t)},
		{"two ML-DSA keys", mldsaKey, newMLDSA65Handle(t)},
		{"wrong order", mldsaKey, ecdsaKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := signing.NewHybridSigner(tc.classical, tc.mldsaKey)
			require.ErrorIs(t, err, signing.ErrHybridKeyPair)
			require.Nil(t, signer)
		})
	}

	s := newSignedHybrid(t)
	for name, pub := range map[string]signing.HybridPublicKey{
		"no key":                {},
		"no classical key":      {MLDSA: s.pub.MLDSA},
		"nil classical key":     {Classical: (*ecdsa.PublicKey)(nil), MLDSA: s.pub.MLDSA},
		"RSA key, no modulus":   {Classical: &rsa.PublicKey{}, MLDSA: s.pub.MLDSA},
		"short Ed25519 key":     {Classical: ed25519.PublicKey{1}, MLDSA: s.pub.MLDSA},
		"ML-DSA in both places": {Classical: s.pub.MLDSA, MLDSA: s.pub.MLDSA},
		"no ML-DSA key":         {Classical: s.pub.Classical},
	} {
		t.Run("verify with "+name, func(t *testing.T) {
			require.ErrorIs(t, signing.VerifyHybrid(pub, s.message, s.sig, s.opts), signing.ErrHybridKeyPair)
		})
	}
}
