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

// Package conformance runs a key backend through the types.KeyProvider
// contract and one section per field of its types.Capabilities (SPEC row
// backend-conformance). A capability the backend claims is driven end to end,
// and a claim that fails is a test failure; a capability it denies must
// answer with the typed unsupported error (see IsUnsupported), never succeed
// and never fail some other way.
//
// The package is exported so a backend registered from another module runs
// the same suite unchanged:
//
//	func TestConformance(t *testing.T) {
//		conformance.Run(t, conformance.Target{
//			New: func(t *testing.T) types.KeyProvider { return newMyBackend(t) },
//		})
//	}
//
// A backend that seals under a symmetric key or under its own key sets
// Target.SealKey (SealKeySymmetric, SealKeyNone); the default seals under a
// generated asymmetric key, as the software backend does.
//
// The suite deletes every key it creates, so it can run against a live key
// service.
package conformance

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512" // SHA-384 and SHA-512 for the P-384 and P-521 digests
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Target describes the backend under test.
type Target struct {
	// New returns the backend under test. It is called once per Run; the
	// suite closes the backend when Run's test ends. Required.
	New func(t *testing.T) types.KeyProvider

	// StoreType stamps every key attribute the suite builds. Empty selects
	// the backend's own Type().
	StoreType types.StoreType

	// Timeout bounds each backend call. Zero selects DefaultTimeout.
	Timeout time.Duration

	// SealKey selects the key the Sealing section seals under, since each
	// backend family seals under its own kind of key. The zero value is
	// SealKeyAsymmetric.
	SealKey SealKey

	// WrapAlgorithm wraps the key material of the Import and Export sections.
	// Empty selects DefaultWrapAlgorithm.
	WrapAlgorithm backend.WrappingAlgorithm
}

// SealKey selects the key the Sealing section names in SealOptions and
// UnsealOptions.
type SealKey int

const (
	// SealKeyAsymmetric seals under a generated key of the cheapest declared
	// asymmetric shape: the software and PKCS#8 backends derive their
	// sealing key from it.
	SealKeyAsymmetric SealKey = iota

	// SealKeySymmetric seals under a generated key of the first declared
	// symmetric algorithm: the PKCS#11, cloud KMS and Vault backends seal
	// with a symmetric key they hold.
	SealKeySymmetric

	// SealKeyNone names no key: the backend seals under its own default
	// key, as the TPM 2.0 backend does under its storage root key.
	SealKeyNone
)

// DefaultTimeout bounds each backend call when Target.Timeout is zero.
const DefaultTimeout = 2 * time.Minute

// IsUnsupported reports whether err is the typed unsupported error a
// backend returns for a capability it denies: backend.ErrNotSupported or
// backend.ErrOperationNotSupported. A nil error is not unsupported.
func IsUnsupported(err error) bool {
	return errors.Is(err, backend.ErrNotSupported) ||
		errors.Is(err, backend.ErrOperationNotSupported)
}

// suite carries the backend under test through the sections of one Run.
type suite struct {
	kp        types.KeyProvider
	caps      types.Capabilities
	storeType types.StoreType
	timeout   time.Duration
	sealKey   SealKey

	wrapAlgorithm backend.WrappingAlgorithm
}

// Run runs every section of the suite against target as subtests of t. Each
// section is named after the Capabilities field it proves.
func Run(t *testing.T, target Target) {
	t.Helper()
	if target.New == nil {
		t.Fatal("conformance: Target.New is required")
	}
	kp := target.New(t)
	if kp == nil {
		t.Fatal("conformance: Target.New returned a nil backend")
	}
	t.Cleanup(func() {
		if err := kp.Close(); err != nil {
			t.Errorf("conformance: close %s backend: %v", kp.Type(), err)
		}
	})

	s := &suite{
		kp:        kp,
		caps:      kp.Capabilities(),
		storeType: target.StoreType,
		timeout:   target.Timeout,
		sealKey:   target.SealKey,

		wrapAlgorithm: target.WrapAlgorithm,
	}
	if s.wrapAlgorithm == "" {
		s.wrapAlgorithm = DefaultWrapAlgorithm
	}
	if s.storeType == "" {
		s.storeType = types.StoreType(kp.Type())
	}
	if s.timeout <= 0 {
		s.timeout = DefaultTimeout
	}

	t.Run("Keys", s.keys)
	t.Run("Signing", s.signing)
	t.Run("Decryption", s.decryption)
	t.Run("KeyRotation", s.keyRotation)
	t.Run("SymmetricEncryption", s.symmetricEncryption)
	t.Run("Sealing", s.sealing)
	t.Run("QuantumSigning", s.quantumSigning)
	t.Run("KeyEncapsulation", s.keyEncapsulation)
	t.Run("Import", s.importKey)
	t.Run("Export", s.export)
	t.Run("KeyAgreement", s.keyAgreement)
}

// ctx returns a context bounded by the suite's per-call timeout.
func (s *suite) ctx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	t.Cleanup(cancel)
	return ctx
}

// shape is one asymmetric key shape the backend declares.
type shape struct {
	name  string
	attrs func(cn string, keyType types.KeyType) (*types.KeyAttributes, error)
}

// asymmetricShapes lists every RSA, ECDSA and Ed25519 shape the backend
// declares in Capabilities().KeyAlgorithms.
func (s *suite) asymmetricShapes() []shape {
	algs := s.caps.KeyAlgorithms
	var shapes []shape
	for _, size := range algs.RSAKeySizes {
		size := size
		shapes = append(shapes, shape{
			name: fmt.Sprintf("RSA-%d", size),
			attrs: func(cn string, keyType types.KeyType) (*types.KeyAttributes, error) {
				return &types.KeyAttributes{
					CN:            cn,
					KeyType:       keyType,
					StoreType:     s.storeType,
					KeyAlgorithm:  x509.RSA,
					RSAAttributes: &types.RSAAttributes{KeySize: size},
				}, nil
			},
		})
	}
	for _, name := range algs.ECDSACurves {
		name := name
		shapes = append(shapes, shape{
			name: "ECDSA-" + name,
			attrs: func(cn string, keyType types.KeyType) (*types.KeyAttributes, error) {
				curve, err := types.ParseCurve(name)
				if err != nil {
					return nil, fmt.Errorf("conformance: declared ECDSA curve %q: %w", name, err)
				}
				return &types.KeyAttributes{
					CN:            cn,
					KeyType:       keyType,
					StoreType:     s.storeType,
					KeyAlgorithm:  x509.ECDSA,
					ECCAttributes: &types.ECCAttributes{Curve: curve},
				}, nil
			},
		})
	}
	if algs.Ed25519 {
		shapes = append(shapes, shape{
			name: "Ed25519",
			attrs: func(cn string, keyType types.KeyType) (*types.KeyAttributes, error) {
				return &types.KeyAttributes{
					CN:           cn,
					KeyType:      keyType,
					StoreType:    s.storeType,
					KeyAlgorithm: x509.Ed25519,
				}, nil
			},
		})
	}
	return shapes
}

// rsaShape returns the smallest declared RSA shape, or false.
func (s *suite) rsaShape() (shape, bool) {
	for _, sh := range s.asymmetricShapes() {
		if sh.name == fmt.Sprintf("RSA-%d", minInt(s.caps.KeyAlgorithms.RSAKeySizes)) {
			return sh, true
		}
	}
	return shape{}, false
}

// firstShape returns the cheapest declared asymmetric shape: an EC or
// Ed25519 shape before an RSA one.
func (s *suite) firstShape() (shape, bool) {
	shapes := s.asymmetricShapes()
	for _, sh := range shapes {
		if sh.name[:3] != "RSA" {
			return sh, true
		}
	}
	if sh, ok := s.rsaShape(); ok {
		return sh, true
	}
	return shape{}, false
}

func minInt(v []int) int {
	m := 0
	for i, x := range v {
		if i == 0 || x < m {
			m = x
		}
	}
	return m
}

// uniqueCN returns a key name no earlier run left behind.
func uniqueCN(t *testing.T, section string) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("conformance: random key name: %v", err)
	}
	return "conformance-" + section + "-" + hex.EncodeToString(b)
}

// generate creates a key of shape sh for keyType and deletes it when t
// ends. The deletion is registered as soon as GenerateKey succeeds, before
// the key is checked, so a key a failing check rejects is still deleted from
// a live key service.
func (s *suite) generate(t *testing.T, sh shape, section string, keyType types.KeyType) (*types.KeyAttributes, crypto.PrivateKey) {
	t.Helper()
	attrs, err := sh.attrs(uniqueCN(t, section), keyType)
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.kp.GenerateKey(s.ctx(t), attrs)
	if err != nil {
		t.Fatalf("conformance: GenerateKey %s: %v", sh.name, err)
	}
	t.Cleanup(func() { s.cleanupKey(t, attrs) })
	if key == nil {
		t.Fatalf("conformance: GenerateKey %s returned a nil key and no error", sh.name)
	}
	return attrs, key
}

// cleanupKey deletes a key the suite created, tolerating one a section
// already deleted.
func (s *suite) cleanupKey(t *testing.T, attrs *types.KeyAttributes) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	if err := s.kp.DeleteKey(ctx, attrs); err != nil && !errors.Is(err, backend.ErrKeyNotFound) {
		t.Errorf("conformance: delete %s after the test: %v", attrs.CN, err)
	}
}

// publicKey returns the public half of a private key the backend returned.
func publicKey(t *testing.T, key crypto.PrivateKey) crypto.PublicKey {
	t.Helper()
	switch k := key.(type) {
	case crypto.Signer:
		return k.Public()
	case crypto.Decrypter:
		return k.Public()
	case interface{ Public() crypto.PublicKey }:
		return k.Public()
	}
	t.Fatalf("conformance: key of type %T has no public half", key)
	return nil
}

// samePublicKey reports whether two public keys are equal.
func samePublicKey(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// keys proves the Keys capability: every backend generates, reads, lists
// and deletes a key of each declared shape, and reports a missing key with
// backend.ErrKeyNotFound.
func (s *suite) keys(t *testing.T) {
	if !s.caps.Keys {
		t.Fatal("conformance: Capabilities().Keys is false; every key backend stores keys")
	}
	shapes := s.asymmetricShapes()
	if len(shapes) == 0 {
		t.Fatal("conformance: Capabilities().KeyAlgorithms declares no asymmetric key shape")
	}

	t.Run("MissingKey", func(t *testing.T) {
		sh := shapes[0]
		attrs, err := sh.attrs(uniqueCN(t, "missing"), backend.KEY_TYPE_TLS)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.kp.GetKey(s.ctx(t), attrs)
		if !errors.Is(err, backend.ErrKeyNotFound) {
			t.Fatalf("conformance: GetKey of a key never created: got %v, want backend.ErrKeyNotFound", err)
		}
	})

	for _, sh := range shapes {
		sh := sh
		t.Run(sh.name, func(t *testing.T) {
			attrs, key := s.generate(t, sh, "keys", backend.KEY_TYPE_TLS)
			pub := publicKey(t, key)
			if err := checkShape(sh.name, pub); err != nil {
				t.Fatal(err)
			}

			got, err := s.kp.GetKey(s.ctx(t), attrs)
			if err != nil {
				t.Fatalf("conformance: GetKey %s after GenerateKey: %v", sh.name, err)
			}
			if !samePublicKey(pub, publicKey(t, got)) {
				t.Fatalf("conformance: GetKey %s returned a different key from GenerateKey", sh.name)
			}

			listed, err := s.kp.ListKeys(s.ctx(t))
			if err != nil {
				t.Fatalf("conformance: ListKeys: %v", err)
			}
			if !listsCN(listed, attrs.CN) {
				t.Fatalf("conformance: ListKeys omits the generated key %s", attrs.CN)
			}

			if err := s.kp.DeleteKey(s.ctx(t), attrs); err != nil {
				t.Fatalf("conformance: DeleteKey %s: %v", sh.name, err)
			}
			if _, err := s.kp.GetKey(s.ctx(t), attrs); !errors.Is(err, backend.ErrKeyNotFound) {
				t.Fatalf("conformance: GetKey %s after DeleteKey: got %v, want backend.ErrKeyNotFound", sh.name, err)
			}
		})
	}
}

// checkShape reports an error when pub is not of the shape named.
func checkShape(name string, pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if want := fmt.Sprintf("RSA-%d", k.N.BitLen()); want != name {
			return fmt.Errorf("conformance: generated %s, want %s", want, name)
		}
	case *ecdsa.PublicKey:
		if want := "ECDSA-" + k.Curve.Params().Name; want != name {
			return fmt.Errorf("conformance: generated %s, want %s", want, name)
		}
	case ed25519.PublicKey:
		if name != "Ed25519" {
			return fmt.Errorf("conformance: generated Ed25519, want %s", name)
		}
	default:
		return fmt.Errorf("conformance: generated a %T public key, want %s", pub, name)
	}
	return nil
}

func listsCN(listed []*types.KeyAttributes, cn string) bool {
	for _, a := range listed {
		if a != nil && a.CN == cn {
			return true
		}
	}
	return false
}

// signing proves the Signing capability: a claimed backend signs with
// every declared shape and the signature verifies under the public key; a
// denying backend refuses Signer with the typed unsupported error.
func (s *suite) signing(t *testing.T) {
	if !s.caps.Signing {
		sh, ok := s.firstShape()
		if !ok {
			t.Fatal("conformance: no declared key shape to drive the Signing denial")
		}
		attrs, _ := s.generate(t, sh, "nosign", backend.KEY_TYPE_SIGNING)
		_, err := s.kp.Signer(s.ctx(t), attrs)
		if !IsUnsupported(err) {
			t.Fatalf("conformance: Signing is denied but Signer returned %v, want the typed unsupported error", err)
		}
		return
	}
	for _, sh := range s.asymmetricShapes() {
		sh := sh
		t.Run(sh.name, func(t *testing.T) {
			attrs, key := s.generate(t, sh, "sign", backend.KEY_TYPE_SIGNING)
			signer, err := s.kp.Signer(s.ctx(t), attrs)
			if err != nil {
				t.Fatalf("conformance: Signer %s: %v", sh.name, err)
			}
			if err := signAndVerify(signer, publicKey(t, key)); err != nil {
				t.Fatalf("conformance: %s: %v", sh.name, err)
			}
		})
	}
}

// signAndVerify signs a fixed message with signer and verifies the
// signature under signer's public key.
// signAndVerify signs a fixed message with signer and verifies the
// signature under want, the public key of the key the caller asked to sign
// with: a signer of some other key fails, whatever public key it reports.
// An ECDSA digest uses the hash its curve's size pairs with (SHA-256 for
// P-256, SHA-384 for P-384, SHA-512 for P-521), which a key service that
// fixes the hash per curve requires.
func signAndVerify(signer crypto.Signer, want crypto.PublicKey) error {
	if !samePublicKey(want, signer.Public()) {
		return errors.New("the signer reports a public key other than the requested key's")
	}
	msg := []byte("go-xkms backend conformance")
	switch pub := want.(type) {
	case ed25519.PublicKey:
		sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		if !ed25519.Verify(pub, msg, sig) {
			return errors.New("the Ed25519 signature does not verify under the requested key")
		}
	case *ecdsa.PublicKey:
		hash := ecdsaHash(pub)
		digest := digestOf(hash, msg)
		sig, err := signer.Sign(rand.Reader, digest, hash)
		if err != nil {
			return fmt.Errorf("sign with %s: %w", hash, err)
		}
		if !ecdsa.VerifyASN1(pub, digest, sig) {
			return errors.New("the ECDSA signature does not verify under the requested key")
		}
	case *rsa.PublicKey:
		digest := digestOf(crypto.SHA256, msg)
		sig, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig); err != nil {
			return fmt.Errorf("the RSA signature does not verify under the requested key: %w", err)
		}
	default:
		return fmt.Errorf("the requested key has a %T public key", want)
	}
	return nil
}

// ecdsaHash returns the hash an ECDSA curve's size pairs with.
func ecdsaHash(pub *ecdsa.PublicKey) crypto.Hash {
	switch bits := pub.Curve.Params().BitSize; {
	case bits > 384:
		return crypto.SHA512
	case bits > 256:
		return crypto.SHA384
	}
	return crypto.SHA256
}

// digestOf hashes msg with hash.
func digestOf(hash crypto.Hash, msg []byte) []byte {
	h := hash.New()
	h.Write(msg)
	return h.Sum(nil)
}

// decryption proves the Decryption capability: a claimed backend decrypts
// an RSA-OAEP ciphertext made under the public key of a declared RSA shape;
// a denying backend refuses Decrypter with the typed unsupported error.
// decryption proves the Decryption capability: a claimed backend decrypts
// an RSA-OAEP ciphertext made under the public key GenerateKey returned for
// an encryption key of a declared RSA shape, and its Decrypter reports that
// key; a denying backend refuses Decrypter with the typed unsupported error.
func (s *suite) decryption(t *testing.T) {
	if !s.caps.Decryption {
		sh, ok := s.rsaShape()
		if !ok {
			sh, ok = s.firstShape()
		}
		if !ok {
			t.Fatal("conformance: no declared key shape to drive the Decryption denial")
		}
		attrs, _ := s.generate(t, sh, "nodecrypt", backend.KEY_TYPE_ENCRYPTION)
		_, err := s.kp.Decrypter(s.ctx(t), attrs)
		if !IsUnsupported(err) {
			t.Fatalf("conformance: Decryption is denied but Decrypter returned %v, want the typed unsupported error", err)
		}
		return
	}
	sh, ok := s.rsaShape()
	if !ok {
		t.Fatal("conformance: Decryption is claimed but KeyAlgorithms declares no RSA key size")
	}
	attrs, key := s.generate(t, sh, "decrypt", backend.KEY_TYPE_ENCRYPTION)
	pub, ok := publicKey(t, key).(*rsa.PublicKey)
	if !ok {
		t.Fatalf("conformance: GenerateKey %s returned a %T public key", sh.name, publicKey(t, key))
	}
	dec, err := s.kp.Decrypter(s.ctx(t), attrs)
	if err != nil {
		t.Fatalf("conformance: Decrypter %s: %v", sh.name, err)
	}
	if !samePublicKey(pub, dec.Public()) {
		t.Fatalf("conformance: Decrypter %s reports a public key other than the requested key's", sh.name)
	}
	msg := []byte("go-xkms backend conformance")
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	if err != nil {
		t.Fatalf("conformance: encrypt under the %s public key: %v", sh.name, err)
	}
	got, err := dec.Decrypt(rand.Reader, ct, &rsa.OAEPOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatalf("conformance: Decrypt %s: %v", sh.name, err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("conformance: Decrypt %s returned %q, want %q", sh.name, got, msg)
	}
}

// keyRotation proves the KeyRotation capability: a claimed backend rotates
// a key and the key still signs or decrypts afterwards; a denying backend
// refuses RotateKey with the typed unsupported error.
// keyRotation proves the KeyRotation capability: a claimed backend rotates
// a key to new key material, so GetKey afterwards returns a different public
// key and the key's Signer signs under it; a denying backend refuses
// RotateKey with the typed unsupported error.
func (s *suite) keyRotation(t *testing.T) {
	sh, ok := s.firstShape()
	if !ok {
		t.Fatal("conformance: no declared key shape to drive KeyRotation")
	}
	attrs, key := s.generate(t, sh, "rotate", backend.KEY_TYPE_SIGNING)
	before := publicKey(t, key)
	err := s.kp.RotateKey(s.ctx(t), attrs)
	if !s.caps.KeyRotation {
		if !IsUnsupported(err) {
			t.Fatalf("conformance: KeyRotation is denied but RotateKey returned %v, want the typed unsupported error", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("conformance: RotateKey %s: %v", sh.name, err)
	}
	rotated, err := s.kp.GetKey(s.ctx(t), attrs)
	if err != nil {
		t.Fatalf("conformance: GetKey %s after RotateKey: %v", sh.name, err)
	}
	after := publicKey(t, rotated)
	if samePublicKey(before, after) {
		t.Fatalf("conformance: RotateKey %s left the key unchanged: GetKey returns the public key from before the rotation", sh.name)
	}
	if err := checkShape(sh.name, after); err != nil {
		t.Fatalf("conformance: GetKey %s after RotateKey: %v", sh.name, err)
	}
	if s.caps.Signing {
		signer, err := s.kp.Signer(s.ctx(t), attrs)
		if err != nil {
			t.Fatalf("conformance: Signer %s after RotateKey: %v", sh.name, err)
		}
		if err := signAndVerify(signer, after); err != nil {
			t.Fatalf("conformance: %s after RotateKey: %v", sh.name, err)
		}
	}
}

// symmetricEncryption proves the SymmetricEncryption capability: a claimed
// backend implements types.SymmetricKeyProvider and round-trips every
// declared symmetric algorithm, refusing a tampered ciphertext; a denying
// backend that implements the interface refuses GenerateSymmetricKey with
// the typed unsupported error.
func (s *suite) symmetricEncryption(t *testing.T) {
	skp, implements := s.kp.(types.SymmetricKeyProvider)
	if !s.caps.SymmetricEncryption {
		if !implements {
			return
		}
		attrs := s.symmetricAttrs(t, types.SymmetricAES256GCM)
		_, err := skp.GenerateSymmetricKey(s.ctx(t), attrs)
		if err == nil {
			s.cleanupKey(t, attrs)
		}
		if !IsUnsupported(err) {
			t.Fatalf("conformance: SymmetricEncryption is denied but GenerateSymmetricKey returned %v, want the typed unsupported error", err)
		}
		return
	}
	if !implements {
		t.Fatalf("conformance: SymmetricEncryption is claimed but %T does not implement types.SymmetricKeyProvider", s.kp)
	}
	algs := s.caps.KeyAlgorithms.Symmetric
	if len(algs) == 0 {
		t.Fatal("conformance: SymmetricEncryption is claimed but KeyAlgorithms declares no symmetric algorithm")
	}
	for _, alg := range algs {
		alg := alg
		t.Run(string(alg), func(t *testing.T) {
			attrs := s.symmetricAttrs(t, alg)
			if _, err := skp.GenerateSymmetricKey(s.ctx(t), attrs); err != nil {
				t.Fatalf("conformance: GenerateSymmetricKey %s: %v", alg, err)
			}
			t.Cleanup(func() { s.cleanupKey(t, attrs) })
			enc, err := skp.SymmetricEncrypter(s.ctx(t), attrs)
			if err != nil {
				t.Fatalf("conformance: SymmetricEncrypter %s: %v", alg, err)
			}
			msg := []byte("go-xkms backend conformance")
			aad := []byte("conformance-aad")
			sealed, err := enc.Encrypt(msg, &types.EncryptOptions{AdditionalData: aad})
			if err != nil {
				t.Fatalf("conformance: Encrypt %s: %v", alg, err)
			}
			got, err := enc.Decrypt(sealed, &types.DecryptOptions{AdditionalData: aad})
			if err != nil {
				t.Fatalf("conformance: Decrypt %s: %v", alg, err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("conformance: Decrypt %s returned %q, want %q", alg, got, msg)
			}
			tampered := *sealed
			tampered.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
			tampered.Ciphertext[0] ^= 0x01
			if _, err := enc.Decrypt(&tampered, &types.DecryptOptions{AdditionalData: aad}); err == nil {
				t.Fatalf("conformance: Decrypt %s accepted a tampered ciphertext", alg)
			}
		})
	}
}

// symmetricAttrs names a fresh symmetric key of algorithm alg.
func (s *suite) symmetricAttrs(t *testing.T, alg types.SymmetricAlgorithm) *types.KeyAttributes {
	t.Helper()
	return &types.KeyAttributes{
		CN:                 uniqueCN(t, "symmetric"),
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          s.storeType,
		SymmetricAlgorithm: alg,
	}
}

// sealing proves the Sealing capability: a claimed backend implements
// types.Sealer, reports CanSeal, and unseals what it sealed under a key it
// generated, refusing a tampered payload; a denying backend that implements
// the interface reports CanSeal false or refuses Seal with the typed
// unsupported error.
// sealing proves the Sealing capability: a claimed backend implements
// types.Sealer, reports CanSeal, and unseals what it sealed under the key
// Target.SealKey selects, refusing the sealed data with any one of its
// payload fields tampered; a denying backend that implements the interface
// refuses Seal under that same key with the typed unsupported error, and
// reports CanSeal false.
func (s *suite) sealing(t *testing.T) {
	sealer, implements := s.kp.(types.Sealer)
	if !s.caps.Sealing {
		if !implements {
			return
		}
		attrs := s.sealKeyAttrs(t)
		sealed, err := sealer.Seal(s.ctx(t), []byte("conformance"), &types.SealOptions{KeyAttributes: attrs})
		if !IsUnsupported(err) {
			t.Fatalf("conformance: Sealing is denied but Seal returned %v (sealed %t), want the typed unsupported error", err, sealed != nil)
		}
		if sealer.CanSeal() {
			t.Fatal("conformance: Sealing is denied but CanSeal reports true")
		}
		return
	}
	if !implements {
		t.Fatalf("conformance: Sealing is claimed but %T does not implement types.Sealer", s.kp)
	}
	if !sealer.CanSeal() {
		t.Fatal("conformance: Sealing is claimed but CanSeal reports false")
	}
	attrs := s.sealKeyAttrs(t)
	msg := []byte("go-xkms backend conformance")
	sealed, err := sealer.Seal(s.ctx(t), msg, &types.SealOptions{KeyAttributes: attrs})
	if err != nil {
		t.Fatalf("conformance: Seal: %v", err)
	}
	if sealed == nil {
		t.Fatal("conformance: Seal returned nil sealed data and no error")
	}
	got, err := sealer.Unseal(s.ctx(t), sealed, &types.UnsealOptions{KeyAttributes: attrs})
	if err != nil {
		t.Fatalf("conformance: Unseal: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("conformance: Unseal returned %q, want %q", got, msg)
	}
	fields := sealedPayload(sealed)
	if len(fields) == 0 {
		t.Fatal("conformance: Seal returned sealed data with every payload field empty")
	}
	for _, field := range fields {
		if bytes.Contains(field.value, msg) {
			t.Fatalf("conformance: the sealed data's %s carries the plaintext", field.name)
		}
		tampered := tamperSealed(sealed, field.name)
		if _, err := sealer.Unseal(s.ctx(t), tampered, &types.UnsealOptions{KeyAttributes: attrs}); err == nil {
			t.Fatalf("conformance: Unseal accepted sealed data with its %s tampered", field.name)
		}
	}
}

// sealKeyAttrs returns the key attributes Seal and Unseal name under
// Target.SealKey, generating the key when the choice needs one; the key is
// deleted when t ends.
func (s *suite) sealKeyAttrs(t *testing.T) *types.KeyAttributes {
	t.Helper()
	switch s.sealKey {
	case SealKeyNone:
		return nil
	case SealKeySymmetric:
		skp, ok := s.kp.(types.SymmetricKeyProvider)
		if !ok {
			t.Fatalf("conformance: Target.SealKey is SealKeySymmetric but %T does not implement types.SymmetricKeyProvider", s.kp)
		}
		algs := s.caps.KeyAlgorithms.Symmetric
		if len(algs) == 0 {
			t.Fatal("conformance: Target.SealKey is SealKeySymmetric but KeyAlgorithms declares no symmetric algorithm")
		}
		attrs := s.symmetricAttrs(t, algs[0])
		if _, err := skp.GenerateSymmetricKey(s.ctx(t), attrs); err != nil {
			t.Fatalf("conformance: GenerateSymmetricKey %s for sealing: %v", algs[0], err)
		}
		t.Cleanup(func() { s.cleanupKey(t, attrs) })
		return attrs
	case SealKeyAsymmetric:
		sh, ok := s.firstShape()
		if !ok {
			t.Fatal("conformance: no declared key shape to seal under")
		}
		attrs, _ := s.generate(t, sh, "seal", backend.KEY_TYPE_STORAGE)
		return attrs
	}
	t.Fatalf("conformance: Target.SealKey %d is not a SealKey", s.sealKey)
	return nil
}

// sealedField is one non-empty payload field of a types.SealedData.
type sealedField struct {
	name  string
	value []byte
}

// sealedPayload lists the non-empty payload fields of sealed: whichever of
// them a backend fills, each must be integrity-protected.
func sealedPayload(sealed *types.SealedData) []sealedField {
	var fields []sealedField
	for _, f := range []sealedField{
		{"Ciphertext", sealed.Ciphertext},
		{"Nonce", sealed.Nonce},
		{"Tag", sealed.Tag},
		{"WrappedDEK", sealed.WrappedDEK},
		{"TPMPublic", sealed.TPMPublic},
		{"TPMPrivate", sealed.TPMPrivate},
	} {
		if len(f.value) > 0 {
			fields = append(fields, f)
		}
	}
	return fields
}

// tamperSealed returns a copy of sealed with the last byte of its field
// named flipped.
func tamperSealed(sealed *types.SealedData, field string) *types.SealedData {
	c := *sealed
	flip := func(b []byte) []byte {
		b = append([]byte(nil), b...)
		b[len(b)-1] ^= 0x01
		return b
	}
	switch field {
	case "Ciphertext":
		c.Ciphertext = flip(c.Ciphertext)
	case "Nonce":
		c.Nonce = flip(c.Nonce)
	case "Tag":
		c.Tag = flip(c.Tag)
	case "WrappedDEK":
		c.WrappedDEK = flip(c.WrappedDEK)
	case "TPMPublic":
		c.TPMPublic = flip(c.TPMPublic)
	case "TPMPrivate":
		c.TPMPrivate = flip(c.TPMPrivate)
	}
	return &c
}

// DefaultMLDSA and DefaultMLKEM are the parameter sets the suite drives
// when a backend claims QuantumSigning or KeyEncapsulation but declares no
// set in Capabilities().KeyAlgorithms. Row pq-capability-matrix makes the
// declaration itself a requirement.
const (
	DefaultMLDSA = types.QuantumAlgorithmMLDSA65
	DefaultMLKEM = types.QuantumAlgorithmMLKEM768
)

// Decapsulator is the private half of an ML-KEM key a backend returns from
// GenerateKey or GetKey: it recovers the shared secret of a ciphertext made
// under the key's public half.
type Decapsulator interface {
	Decapsulate(ciphertext []byte) (sharedSecret []byte, err error)
}

// quantumAttrs names a fresh post-quantum key of algorithm alg.
func (s *suite) quantumAttrs(t *testing.T, section string, keyType types.KeyType, alg types.QuantumAlgorithm) *types.KeyAttributes {
	t.Helper()
	return &types.KeyAttributes{
		CN:                uniqueCN(t, section),
		KeyType:           keyType,
		StoreType:         s.storeType,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: alg},
	}
}

// generateQuantum creates a post-quantum key and deletes it when t ends.
func (s *suite) generateQuantum(t *testing.T, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	t.Helper()
	key, err := s.kp.GenerateKey(s.ctx(t), attrs)
	if err == nil {
		t.Cleanup(func() { s.cleanupKey(t, attrs) })
	}
	return key, err
}

// quantumSigning proves the QuantumSigning capability: a claimed backend
// generates an ML-DSA key of each declared set (DefaultMLDSA when none is
// declared), and its Signer's signature verifies under FIPS 204 and fails
// for another message. The Signer signs under the context *mldsa.Options
// carries and refuses options that name a hash. A denying backend declares no ML-DSA set and refuses
// to generate an ML-DSA key with the typed unsupported error.
func (s *suite) quantumSigning(t *testing.T) {
	algs := s.caps.KeyAlgorithms.MLDSA
	if !s.caps.QuantumSigning {
		if len(algs) > 0 {
			t.Fatalf("conformance: QuantumSigning is denied but KeyAlgorithms declares ML-DSA %v", algs)
		}
		_, err := s.generateQuantum(t, s.quantumAttrs(t, "nomldsa", backend.KEY_TYPE_TLS, DefaultMLDSA))
		if !IsUnsupported(err) {
			t.Fatalf("conformance: QuantumSigning is denied but GenerateKey %s returned %v, want the typed unsupported error", DefaultMLDSA, err)
		}
		return
	}
	if len(algs) == 0 {
		algs = []types.QuantumAlgorithm{DefaultMLDSA}
	}
	for _, alg := range algs {
		alg := alg
		t.Run(string(alg), func(t *testing.T) {
			attrs := s.quantumAttrs(t, "mldsa", backend.KEY_TYPE_TLS, alg)
			if _, err := s.generateQuantum(t, attrs); err != nil {
				t.Fatalf("conformance: GenerateKey %s: %v", alg, err)
			}
			signer, err := s.kp.Signer(s.ctx(t), attrs)
			if err != nil {
				t.Fatalf("conformance: Signer %s: %v", alg, err)
			}
			pub, err := mldsaPublicKey(alg, signer.Public())
			if err != nil {
				t.Fatalf("conformance: %s public key: %v", alg, err)
			}
			msg := []byte("go-xkms backend conformance")
			sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
			if err != nil {
				t.Fatalf("conformance: Sign %s: %v", alg, err)
			}
			if err := mldsa.Verify(pub, msg, sig, nil); err != nil {
				t.Fatalf("conformance: the %s signature does not verify: %v", alg, err)
			}
			if err := mldsa.Verify(pub, []byte("another message"), sig, nil); err == nil {
				t.Fatalf("conformance: the %s signature verifies for another message", alg)
			}

			inContext := &mldsa.Options{Context: "go-xkms conformance"}
			sig, err = signer.Sign(rand.Reader, msg, inContext)
			if err != nil {
				t.Fatalf("conformance: Sign %s with a context: %v", alg, err)
			}
			if err := mldsa.Verify(pub, msg, sig, inContext); err != nil {
				t.Fatalf("conformance: the %s signature does not verify under its context: %v", alg, err)
			}
			for _, other := range []*mldsa.Options{nil, {Context: "another context"}} {
				if err := mldsa.Verify(pub, msg, sig, other); err == nil {
					t.Fatalf("conformance: the %s signature verifies under a context other than its own", alg)
				}
			}

			digest := sha256.Sum256(msg)
			if _, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256); err == nil {
				t.Fatalf("conformance: the %s signer signs a SHA-256 digest, want a refusal: ML-DSA signs the message", alg)
			}
		})
	}
}

// mldsaParameters maps a declared ML-DSA set to its FIPS 204 parameters.
func mldsaParameters(alg types.QuantumAlgorithm) (mldsa.Parameters, error) {
	switch alg {
	case types.QuantumAlgorithmMLDSA44:
		return mldsa.MLDSA44(), nil
	case types.QuantumAlgorithmMLDSA65:
		return mldsa.MLDSA65(), nil
	case types.QuantumAlgorithmMLDSA87:
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, fmt.Errorf("conformance: %q is not an ML-DSA parameter set", alg)
}

// mldsaPublicKey returns the FIPS 204 public key of pub: a *mldsa.PublicKey,
// a key that converts to one (MLDSA()), or one that encodes itself (Bytes()).
// mldsaPublicKey returns the FIPS 204 public key of pub: a *mldsa.PublicKey,
// a key that converts to one (MLDSA()), or one that encodes itself
// (Bytes()). The key must be of the declared parameter set alg: a key of
// another set is refused, though its own signatures verify.
func mldsaPublicKey(alg types.QuantumAlgorithm, pub crypto.PublicKey) (*mldsa.PublicKey, error) {
	params, err := mldsaParameters(alg)
	if err != nil {
		return nil, err
	}
	var key *mldsa.PublicKey
	switch k := pub.(type) {
	case *mldsa.PublicKey:
		key = k
	case interface {
		MLDSA() (*mldsa.PublicKey, error)
	}:
		if key, err = k.MLDSA(); err != nil {
			return nil, err
		}
	case interface{ Bytes() []byte }:
		return mldsa.NewPublicKey(params, k.Bytes())
	default:
		return nil, fmt.Errorf("a %T public key is not an ML-DSA key", pub)
	}
	if key == nil {
		return nil, fmt.Errorf("the %T public key converts to no ML-DSA key", pub)
	}
	if key.Parameters() != params {
		return nil, fmt.Errorf("the key is %s, not the declared %s", key.Parameters(), alg)
	}
	return key, nil
}

// keyEncapsulation proves the KeyEncapsulation capability: a claimed
// backend generates an ML-KEM key of each declared set (DefaultMLKEM when
// none is declared) whose private half decapsulates, to the same shared
// secret, a ciphertext made under its public half with FIPS 203, and to a
// different one for a tampered ciphertext; a denying backend declares no
// ML-KEM set and refuses to generate an ML-KEM key with the typed
// unsupported error.
func (s *suite) keyEncapsulation(t *testing.T) {
	algs := s.caps.KeyAlgorithms.MLKEM
	if !s.caps.KeyEncapsulation {
		if len(algs) > 0 {
			t.Fatalf("conformance: KeyEncapsulation is denied but KeyAlgorithms declares ML-KEM %v", algs)
		}
		_, err := s.generateQuantum(t, s.quantumAttrs(t, "nomlkem", backend.KEY_TYPE_ENCRYPTION, DefaultMLKEM))
		if !IsUnsupported(err) {
			t.Fatalf("conformance: KeyEncapsulation is denied but GenerateKey %s returned %v, want the typed unsupported error", DefaultMLKEM, err)
		}
		return
	}
	if len(algs) == 0 {
		algs = []types.QuantumAlgorithm{DefaultMLKEM}
	}
	for _, alg := range algs {
		alg := alg
		t.Run(string(alg), func(t *testing.T) {
			attrs := s.quantumAttrs(t, "mlkem", backend.KEY_TYPE_ENCRYPTION, alg)
			key, err := s.generateQuantum(t, attrs)
			if err != nil {
				t.Fatalf("conformance: GenerateKey %s: %v", alg, err)
			}
			dec, ok := key.(Decapsulator)
			if !ok {
				t.Fatalf("conformance: the %s key of type %T cannot decapsulate", alg, key)
			}
			ct, want, err := mlkemEncapsulate(alg, publicKey(t, key))
			if err != nil {
				t.Fatalf("conformance: encapsulate under the %s public key: %v", alg, err)
			}
			got, err := dec.Decapsulate(ct)
			if err != nil {
				t.Fatalf("conformance: Decapsulate %s: %v", alg, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("conformance: Decapsulate %s recovered a different shared secret", alg)
			}
			tampered := append([]byte(nil), ct...)
			tampered[0] ^= 0x01
			if other, err := dec.Decapsulate(tampered); err == nil && bytes.Equal(other, want) {
				t.Fatalf("conformance: Decapsulate %s recovered the shared secret from a tampered ciphertext", alg)
			}
		})
	}
}

// mlkemEncapsulate encapsulates a fresh shared secret under pub with the
// FIPS 203 parameter set alg names.
func mlkemEncapsulate(alg types.QuantumAlgorithm, pub crypto.PublicKey) (ciphertext, sharedSecret []byte, err error) {
	enc, ok := pub.(interface{ Bytes() []byte })
	if !ok {
		return nil, nil, fmt.Errorf("a %T public key does not encode itself", pub)
	}
	switch alg {
	case types.QuantumAlgorithmMLKEM768:
		ek, err := mlkem.NewEncapsulationKey768(enc.Bytes())
		if err != nil {
			return nil, nil, err
		}
		sharedSecret, ciphertext = ek.Encapsulate()
		return ciphertext, sharedSecret, nil
	case types.QuantumAlgorithmMLKEM1024:
		ek, err := mlkem.NewEncapsulationKey1024(enc.Bytes())
		if err != nil {
			return nil, nil, err
		}
		sharedSecret, ciphertext = ek.Encapsulate()
		return ciphertext, sharedSecret, nil
	}
	return nil, nil, fmt.Errorf("%q is not an ML-KEM parameter set the suite drives", alg)
}
