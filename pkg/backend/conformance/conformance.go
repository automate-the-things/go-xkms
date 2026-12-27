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
// The KeyAlgorithms section holds the declared key shapes to the same rule in
// both directions: a declared shape that fails its round trip fails the
// backend, and so does a shape of the suite's fixed list that generates and
// round-trips without being declared. KeyAlgorithms.HMAC is not driven,
// because the backend contract has no MAC operation.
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
	"crypto/ecdh"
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
	"slices"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/x25519"
	"github.com/jeremyhahn/go-xkms/pkg/quantum/mlkem512"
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
	t.Run("KeyAlgorithms", s.keyAlgorithms)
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
		shapes = append(shapes, s.rsaKeyShape(size))
	}
	for _, name := range algs.ECDSACurves {
		shapes = append(shapes, s.ecdsaKeyShape(name))
	}
	if algs.Ed25519 {
		shapes = append(shapes, s.ed25519KeyShape())
	}
	return shapes
}

// rsaKeyShape is the RSA key of size bits.
func (s *suite) rsaKeyShape(size int) shape {
	return shape{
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
	}
}

// ecdsaKeyShape is the ECDSA key on the curve of NIST name name.
func (s *suite) ecdsaKeyShape(name string) shape {
	return shape{
		name: "ECDSA-" + name,
		attrs: func(cn string, keyType types.KeyType) (*types.KeyAttributes, error) {
			curve, err := types.ParseCurve(name)
			if err != nil {
				return nil, fmt.Errorf("conformance: ECDSA curve %q: %w", name, err)
			}
			return &types.KeyAttributes{
				CN:            cn,
				KeyType:       keyType,
				StoreType:     s.storeType,
				KeyAlgorithm:  x509.ECDSA,
				ECCAttributes: &types.ECCAttributes{Curve: curve},
			}, nil
		},
	}
}

// ed25519KeyShape is the Ed25519 signing key.
func (s *suite) ed25519KeyShape() shape {
	return shape{
		name: "Ed25519",
		attrs: func(cn string, keyType types.KeyType) (*types.KeyAttributes, error) {
			return &types.KeyAttributes{
				CN:           cn,
				KeyType:      keyType,
				StoreType:    s.storeType,
				KeyAlgorithm: x509.Ed25519,
			}, nil
		},
	}
}

// x25519KeyShape is the X25519 key-agreement key.
func (s *suite) x25519KeyShape() shape {
	return shape{
		name: "X25519",
		attrs: func(cn string, keyType types.KeyType) (*types.KeyAttributes, error) {
			return &types.KeyAttributes{
				CN:               cn,
				KeyType:          keyType,
				StoreType:        s.storeType,
				X25519Attributes: &types.X25519Attributes{},
			}, nil
		},
	}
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
	attrs, key, err := s.tryGenerate(t, sh, section, keyType)
	if err != nil {
		t.Fatalf("conformance: %v", err)
	}
	return attrs, key
}

// tryGenerate is generate for a shape the backend may refuse: it returns
// the refusal, and a nil key, as an error.
func (s *suite) tryGenerate(t *testing.T, sh shape, section string, keyType types.KeyType) (*types.KeyAttributes, crypto.PrivateKey, error) {
	t.Helper()
	attrs, err := sh.attrs(uniqueCN(t, section), keyType)
	if err != nil {
		return nil, nil, err
	}
	key, err := s.kp.GenerateKey(s.ctx(t), attrs)
	if err != nil {
		return nil, nil, fmt.Errorf("GenerateKey %s: %w", sh.name, err)
	}
	t.Cleanup(func() { s.cleanupKey(t, attrs) })
	if key == nil {
		return nil, nil, fmt.Errorf("GenerateKey %s returned a nil key and no error", sh.name)
	}
	return attrs, key, nil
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
	pub, err := publicHalf(key)
	if err != nil {
		t.Fatalf("conformance: %v", err)
	}
	return pub
}

// publicHalf returns the public half of a key a backend generated.
func publicHalf(key crypto.PrivateKey) (crypto.PublicKey, error) {
	if k, ok := key.(interface{ Public() crypto.PublicKey }); ok {
		return k.Public(), nil
	}
	return nil, fmt.Errorf("key of type %T has no public half", key)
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
	if err := s.oaepRoundTrip(t, sh); err != nil {
		t.Fatalf("conformance: %v", err)
	}
}

// oaepRoundTrip generates an RSA key of shape sh and decrypts, with the
// backend's Decrypter, a message encrypted under its public key.
func (s *suite) oaepRoundTrip(t *testing.T, sh shape) error {
	t.Helper()
	attrs, key, err := s.tryGenerate(t, sh, "decrypt", backend.KEY_TYPE_ENCRYPTION)
	if err != nil {
		return err
	}
	half, err := publicHalf(key)
	if err != nil {
		return err
	}
	pub, ok := half.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("GenerateKey %s returned a %T public key", sh.name, half)
	}
	if err := checkShape(sh.name, pub); err != nil {
		return err
	}
	dec, err := s.kp.Decrypter(s.ctx(t), attrs)
	if err != nil {
		return fmt.Errorf("decrypter %s: %w", sh.name, err)
	}
	if !samePublicKey(pub, dec.Public()) {
		return fmt.Errorf("decrypter %s reports a public key other than the requested key's", sh.name)
	}
	msg := []byte("go-xkms backend conformance")
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	if err != nil {
		return fmt.Errorf("encrypt under the %s public key: %w", sh.name, err)
	}
	got, err := dec.Decrypt(rand.Reader, ct, &rsa.OAEPOptions{Hash: crypto.SHA256})
	if err != nil {
		return fmt.Errorf("decrypt %s: %w", sh.name, err)
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("decrypt %s returned %q, want %q", sh.name, got, msg)
	}
	return nil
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
			if err := s.symmetricRoundTrip(t, alg); err != nil {
				t.Fatalf("conformance: %v", err)
			}
		})
	}
}

// symmetricRoundTrip generates a key of algorithm alg, decrypts what it
// encrypted and checks that a tampered ciphertext is refused.
func (s *suite) symmetricRoundTrip(t *testing.T, alg types.SymmetricAlgorithm) error {
	t.Helper()
	skp, ok := s.kp.(types.SymmetricKeyProvider)
	if !ok {
		return fmt.Errorf("%T does not implement types.SymmetricKeyProvider", s.kp)
	}
	attrs := s.symmetricAttrs(t, alg)
	if _, err := skp.GenerateSymmetricKey(s.ctx(t), attrs); err != nil {
		return fmt.Errorf("GenerateSymmetricKey %s: %w", alg, err)
	}
	t.Cleanup(func() { s.cleanupKey(t, attrs) })
	enc, err := skp.SymmetricEncrypter(s.ctx(t), attrs)
	if err != nil {
		return fmt.Errorf("SymmetricEncrypter %s: %w", alg, err)
	}
	msg := []byte("go-xkms backend conformance")
	aad := []byte("conformance-aad")
	sealed, err := enc.Encrypt(msg, &types.EncryptOptions{AdditionalData: aad})
	if err != nil {
		return fmt.Errorf("encrypt %s: %w", alg, err)
	}
	got, err := enc.Decrypt(sealed, &types.DecryptOptions{AdditionalData: aad})
	if err != nil {
		return fmt.Errorf("decrypt %s: %w", alg, err)
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("decrypt %s returned %q, want %q", alg, got, msg)
	}
	tampered := *sealed
	tampered.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
	tampered.Ciphertext[0] ^= 0x01
	if _, err := enc.Decrypt(&tampered, &types.DecryptOptions{AdditionalData: aad}); err == nil {
		return fmt.Errorf("decrypt %s accepted a tampered ciphertext", alg)
	}
	return nil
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
// generates an ML-DSA key of each declared set, of which there is at
// least one, and its Signer's signature verifies under FIPS 204 and fails
// for another message. The Signer signs under the context *mldsa.Options
// carries and refuses options that name a hash. A denying backend declares
// no ML-DSA set and refuses to generate an ML-DSA key with the typed
// unsupported error.
func (s *suite) quantumSigning(t *testing.T) {
	algs := s.caps.KeyAlgorithms.MLDSA
	if !s.caps.QuantumSigning {
		if len(algs) > 0 {
			t.Fatalf("conformance: QuantumSigning is denied but KeyAlgorithms declares ML-DSA %v", algs)
		}
		alg := types.QuantumAlgorithmMLDSA65
		_, err := s.generateQuantum(t, s.quantumAttrs(t, "nomldsa", backend.KEY_TYPE_TLS, alg))
		if !IsUnsupported(err) {
			t.Fatalf("conformance: QuantumSigning is denied but GenerateKey %s returned %v, want the typed unsupported error", alg, err)
		}
		return
	}
	if len(algs) == 0 {
		t.Fatalf("conformance: QuantumSigning is claimed but KeyAlgorithms.MLDSA declares none of %v", mldsaShapes)
	}
	for _, alg := range algs {
		t.Run(string(alg), func(t *testing.T) {
			signer, pub, err := s.mldsaRoundTrip(t, alg)
			if err != nil {
				t.Fatalf("conformance: %v", err)
			}

			msg := []byte("go-xkms backend conformance")
			inContext := &mldsa.Options{Context: "go-xkms conformance"}
			sig, err := signer.Sign(rand.Reader, msg, inContext)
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

// mldsaRoundTrip generates an ML-DSA key of set alg and verifies its
// Signer's signature under FIPS 204. It returns the Signer and the key's
// public half.
func (s *suite) mldsaRoundTrip(t *testing.T, alg types.QuantumAlgorithm) (crypto.Signer, *mldsa.PublicKey, error) {
	t.Helper()
	attrs := s.quantumAttrs(t, "mldsa", backend.KEY_TYPE_TLS, alg)
	if _, err := s.generateQuantum(t, attrs); err != nil {
		return nil, nil, fmt.Errorf("GenerateKey %s: %w", alg, err)
	}
	signer, err := s.kp.Signer(s.ctx(t), attrs)
	if err != nil {
		return nil, nil, fmt.Errorf("signer %s: %w", alg, err)
	}
	pub, err := mldsaPublicKey(alg, signer.Public())
	if err != nil {
		return nil, nil, fmt.Errorf("%s public key: %w", alg, err)
	}
	msg := []byte("go-xkms backend conformance")
	sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		return nil, nil, fmt.Errorf("sign %s: %w", alg, err)
	}
	if err := mldsa.Verify(pub, msg, sig, nil); err != nil {
		return nil, nil, fmt.Errorf("the %s signature does not verify: %w", alg, err)
	}
	if err := mldsa.Verify(pub, []byte("another message"), sig, nil); err == nil {
		return nil, nil, fmt.Errorf("the %s signature verifies for another message", alg)
	}
	return signer, pub, nil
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
// backend generates an ML-KEM key of each declared set, of which
// there is at least one, whose private half decapsulates, to the same shared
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
		alg := types.QuantumAlgorithmMLKEM768
		_, err := s.generateQuantum(t, s.quantumAttrs(t, "nomlkem", backend.KEY_TYPE_ENCRYPTION, alg))
		if !IsUnsupported(err) {
			t.Fatalf("conformance: KeyEncapsulation is denied but GenerateKey %s returned %v, want the typed unsupported error", alg, err)
		}
		return
	}
	if len(algs) == 0 {
		t.Fatalf("conformance: KeyEncapsulation is claimed but KeyAlgorithms.MLKEM declares none of %v", mlkemShapes)
	}
	for _, alg := range algs {
		t.Run(string(alg), func(t *testing.T) {
			if err := s.mlkemRoundTrip(t, alg); err != nil {
				t.Fatalf("conformance: %v", err)
			}
		})
	}
}

// mlkemRoundTrip generates an ML-KEM key of set alg and decapsulates with
// it the shared secret of a ciphertext made under its public half.
func (s *suite) mlkemRoundTrip(t *testing.T, alg types.QuantumAlgorithm) error {
	t.Helper()
	key, err := s.generateQuantum(t, s.quantumAttrs(t, "mlkem", backend.KEY_TYPE_ENCRYPTION, alg))
	if err != nil {
		return fmt.Errorf("GenerateKey %s: %w", alg, err)
	}
	dec, ok := key.(Decapsulator)
	if !ok {
		return fmt.Errorf("the %s key of type %T cannot decapsulate", alg, key)
	}
	pub, err := publicHalf(key)
	if err != nil {
		return err
	}
	ct, want, err := mlkemEncapsulate(alg, pub)
	if err != nil {
		return fmt.Errorf("encapsulate under the %s public key: %w", alg, err)
	}
	got, err := dec.Decapsulate(ct)
	if err != nil {
		return fmt.Errorf("decapsulate %s: %w", alg, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("decapsulate %s recovered a different shared secret", alg)
	}
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0x01
	if other, err := dec.Decapsulate(tampered); err == nil && bytes.Equal(other, want) {
		return fmt.Errorf("decapsulate %s recovered the shared secret from a tampered ciphertext", alg)
	}
	return nil
}

// mlkemEncapsulate encapsulates a fresh shared secret under pub with the
// FIPS 203 parameter set alg names.
func mlkemEncapsulate(alg types.QuantumAlgorithm, pub crypto.PublicKey) (ciphertext, sharedSecret []byte, err error) {
	enc, ok := pub.(interface{ Bytes() []byte })
	if !ok {
		return nil, nil, fmt.Errorf("a %T public key does not encode itself", pub)
	}
	switch alg {
	case types.QuantumAlgorithmMLKEM512:
		// crypto/mlkem has no 512 set.
		kem, err := mlkem512.New()
		if err != nil {
			return nil, nil, err
		}
		defer kem.Clean()
		return kem.Encapsulate(enc.Bytes())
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

// The shapes the KeyAlgorithms section attempts on every backend, declared
// or not.
var (
	rsaShapes       = []int{types.RSAKeySize2048, types.RSAKeySize3072, types.RSAKeySize4096}
	ecdsaShapes     = []string{"P-256", "P-384", "P-521"}
	symmetricShapes = []types.SymmetricAlgorithm{
		types.SymmetricAES128GCM, types.SymmetricAES192GCM, types.SymmetricAES256GCM,
		types.SymmetricChaCha20Poly1305, types.SymmetricXChaCha20Poly1305,
	}
	mldsaShapes = []types.QuantumAlgorithm{
		types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA65, types.QuantumAlgorithmMLDSA87,
	}
	mlkemShapes = []types.QuantumAlgorithm{
		types.QuantumAlgorithmMLKEM512, types.QuantumAlgorithmMLKEM768, types.QuantumAlgorithmMLKEM1024,
	}
)

// keyAlgorithms proves Capabilities().KeyAlgorithms field by field: every
// declared shape round-trips and no shape of the fixed list round-trips
// undeclared.
func (s *suite) keyAlgorithms(t *testing.T) {
	algs := s.caps.KeyAlgorithms
	t.Run("RSAKeySizes", func(t *testing.T) {
		checkField(t, "RSAKeySizes", rsaShapes, algs.RSAKeySizes, func(t *testing.T, size int) (string, error) {
			sh := s.rsaKeyShape(size)
			err := s.signRoundTrip(t, sh)
			if err == nil {
				return sh.name, nil
			}
			// A backend may keep RSA keys for decryption only.
			if decErr := s.oaepRoundTrip(t, sh); decErr != nil {
				return sh.name, errors.Join(err, decErr)
			}
			return sh.name, nil
		})
	})
	t.Run("ECDSACurves", func(t *testing.T) {
		checkField(t, "ECDSACurves", ecdsaShapes, algs.ECDSACurves, func(t *testing.T, curve string) (string, error) {
			sh := s.ecdsaKeyShape(curve)
			return sh.name, s.signRoundTrip(t, sh)
		})
	})
	t.Run("Ed25519", func(t *testing.T) {
		checkFlag(t, "Ed25519", algs.Ed25519, func(t *testing.T) error {
			return s.signRoundTrip(t, s.ed25519KeyShape())
		})
	})
	t.Run("X25519", func(t *testing.T) {
		checkFlag(t, "X25519", algs.X25519, s.x25519RoundTrip)
	})
	t.Run("Symmetric", func(t *testing.T) {
		checkField(t, "Symmetric", symmetricShapes, algs.Symmetric, func(t *testing.T, alg types.SymmetricAlgorithm) (string, error) {
			return string(alg), s.symmetricRoundTrip(t, alg)
		})
	})
	t.Run("MLDSA", func(t *testing.T) {
		checkField(t, "MLDSA", mldsaShapes, algs.MLDSA, func(t *testing.T, alg types.QuantumAlgorithm) (string, error) {
			_, _, err := s.mldsaRoundTrip(t, alg)
			return string(alg), err
		})
	})
	t.Run("MLKEM", func(t *testing.T) {
		checkField(t, "MLKEM", mlkemShapes, algs.MLKEM, func(t *testing.T, alg types.QuantumAlgorithm) (string, error) {
			return string(alg), s.mlkemRoundTrip(t, alg)
		})
	})
}

// checkField drives every shape of fixed and of declared through roundTrip,
// which returns the shape's name, and fails the shapes whose outcome differs
// from the declaration.
func checkField[S comparable](t *testing.T, field string, fixed, declared []S, roundTrip func(*testing.T, S) (string, error)) {
	t.Helper()
	all := slices.Clone(fixed)
	for _, sh := range declared {
		if !slices.Contains(all, sh) {
			all = append(all, sh)
		}
	}
	for _, sh := range all {
		t.Run(fmt.Sprint(sh), func(t *testing.T) {
			name, err := roundTrip(t, sh)
			checkDeclared(t, field, name, slices.Contains(declared, sh), err)
		})
	}
}

// checkFlag is checkField for a field that declares one shape, its own name.
func checkFlag(t *testing.T, field string, declared bool, roundTrip func(*testing.T) error) {
	t.Helper()
	checkDeclared(t, field, field, declared, roundTrip(t))
}

// checkDeclared compares the round trip's outcome with the declaration.
func checkDeclared(t *testing.T, field, name string, declared bool, err error) {
	t.Helper()
	switch {
	case declared && err != nil:
		t.Errorf("conformance: KeyAlgorithms.%s declares %s but its round trip fails: %v", field, name, err)
	case !declared && err == nil:
		t.Errorf("conformance: %s generates and round-trips but KeyAlgorithms.%s does not declare it", name, field)
	}
}

// signRoundTrip generates a signing key of shape sh and verifies its
// Signer's signature under the generated public key.
func (s *suite) signRoundTrip(t *testing.T, sh shape) error {
	t.Helper()
	attrs, key, err := s.tryGenerate(t, sh, "shape", backend.KEY_TYPE_SIGNING)
	if err != nil {
		return err
	}
	pub, err := publicHalf(key)
	if err != nil {
		return err
	}
	if err := checkShape(sh.name, pub); err != nil {
		return err
	}
	signer, err := s.kp.Signer(s.ctx(t), attrs)
	if err != nil {
		return fmt.Errorf("signer %s: %w", sh.name, err)
	}
	return signAndVerify(signer, pub)
}

// x25519RoundTrip generates two X25519 keys and derives the same shared
// secret in both directions through types.KeyAgreement, then derives with a
// key made outside the backend the secret crypto/ecdh computes for that
// peer, so an answer that is only consistent with itself fails.
func (s *suite) x25519RoundTrip(t *testing.T) error {
	t.Helper()
	agreement, ok := s.kp.(types.KeyAgreement)
	if !ok {
		return fmt.Errorf("%T does not implement types.KeyAgreement", s.kp)
	}
	var attrs [2]*types.KeyAttributes
	var pubs [2]crypto.PublicKey
	for i := range attrs {
		a, key, err := s.tryGenerate(t, s.x25519KeyShape(), "x25519", backend.KEY_TYPE_ENCRYPTION)
		if err != nil {
			return err
		}
		pub, err := publicHalf(key)
		if err != nil {
			return err
		}
		attrs[i], pubs[i] = a, pub
	}
	first, err := agreement.DeriveSharedSecret(s.ctx(t), attrs[0], pubs[1])
	if err != nil {
		return fmt.Errorf("DeriveSharedSecret X25519: %w", err)
	}
	second, err := agreement.DeriveSharedSecret(s.ctx(t), attrs[1], pubs[0])
	if err != nil {
		return fmt.Errorf("DeriveSharedSecret X25519 in the other direction: %w", err)
	}
	if !bytes.Equal(first, second) {
		return errors.New("DeriveSharedSecret X25519 derives different secrets in the two directions")
	}

	peerPub, want, err := x25519Peer(pubs[0])
	if err != nil {
		return err
	}
	got, err := agreement.DeriveSharedSecret(s.ctx(t), attrs[0], peerPub)
	if err != nil {
		return fmt.Errorf("DeriveSharedSecret X25519 with an outside peer: %w", err)
	}
	if !bytes.Equal(got, want) {
		return errors.New("DeriveSharedSecret X25519 derives a secret other than the outside peer's")
	}
	return nil
}

// x25519Peer makes an X25519 key outside the backend. It returns the key's
// public half, in the type the backend gave its own public key pub, and the
// secret the key shares with pub.
func x25519Peer(pub crypto.PublicKey) (peerPub crypto.PublicKey, secret []byte, err error) {
	enc, ok := pub.(interface{ Bytes() []byte })
	if !ok {
		return nil, nil, fmt.Errorf("a %T public key does not encode itself", pub)
	}
	own, err := ecdh.X25519().NewPublicKey(enc.Bytes())
	if err != nil {
		return nil, nil, fmt.Errorf("X25519 public key: %w", err)
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("X25519 peer key: %w", err)
	}
	if secret, err = peer.ECDH(own); err != nil {
		return nil, nil, fmt.Errorf("X25519 peer agreement: %w", err)
	}
	if _, raw := pub.(*ecdh.PublicKey); raw {
		return peer.PublicKey(), secret, nil
	}
	wrapped, err := x25519.NewPublicKeyStorage(peer.PublicKey())
	return wrapped, secret, err
}
