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
// The suite deletes every key it creates, so it can run against a live key
// service.
package conformance

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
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
}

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
	attrs func(cn string) (*types.KeyAttributes, error)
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
			attrs: func(cn string) (*types.KeyAttributes, error) {
				return &types.KeyAttributes{
					CN:            cn,
					KeyType:       backend.KEY_TYPE_TLS,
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
			attrs: func(cn string) (*types.KeyAttributes, error) {
				curve, err := types.ParseCurve(name)
				if err != nil {
					return nil, fmt.Errorf("conformance: declared ECDSA curve %q: %w", name, err)
				}
				return &types.KeyAttributes{
					CN:            cn,
					KeyType:       backend.KEY_TYPE_TLS,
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
			attrs: func(cn string) (*types.KeyAttributes, error) {
				return &types.KeyAttributes{
					CN:           cn,
					KeyType:      backend.KEY_TYPE_TLS,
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

// generate creates a key of shape sh and deletes it when t ends.
func (s *suite) generate(t *testing.T, sh shape, section string) (*types.KeyAttributes, crypto.PrivateKey) {
	t.Helper()
	attrs, err := sh.attrs(uniqueCN(t, section))
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.kp.GenerateKey(s.ctx(t), attrs)
	if err != nil {
		t.Fatalf("conformance: GenerateKey %s: %v", sh.name, err)
	}
	if key == nil {
		t.Fatalf("conformance: GenerateKey %s returned a nil key and no error", sh.name)
	}
	t.Cleanup(func() { s.cleanupKey(t, attrs) })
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
		attrs, err := sh.attrs(uniqueCN(t, "missing"))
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
			attrs, key := s.generate(t, sh, "keys")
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
		attrs, _ := s.generate(t, sh, "nosign")
		_, err := s.kp.Signer(s.ctx(t), attrs)
		if !IsUnsupported(err) {
			t.Fatalf("conformance: Signing is denied but Signer returned %v, want the typed unsupported error", err)
		}
		return
	}
	for _, sh := range s.asymmetricShapes() {
		sh := sh
		t.Run(sh.name, func(t *testing.T) {
			attrs, _ := s.generate(t, sh, "sign")
			signer, err := s.kp.Signer(s.ctx(t), attrs)
			if err != nil {
				t.Fatalf("conformance: Signer %s: %v", sh.name, err)
			}
			if err := signAndVerify(signer); err != nil {
				t.Fatalf("conformance: %s: %v", sh.name, err)
			}
		})
	}
}

// signAndVerify signs a fixed message with signer and verifies the
// signature under signer's public key.
func signAndVerify(signer crypto.Signer) error {
	msg := []byte("go-xkms backend conformance")
	digest := sha256.Sum256(msg)
	switch pub := signer.Public().(type) {
	case ed25519.PublicKey:
		sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		if !ed25519.Verify(pub, msg, sig) {
			return errors.New("the Ed25519 signature does not verify")
		}
	case *ecdsa.PublicKey:
		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return errors.New("the ECDSA signature does not verify")
		}
	case *rsa.PublicKey:
		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return fmt.Errorf("the RSA signature does not verify: %w", err)
		}
	default:
		return fmt.Errorf("signer has a %T public key", pub)
	}
	return nil
}

// decryption proves the Decryption capability: a claimed backend decrypts
// an RSA-OAEP ciphertext made under the public key of a declared RSA shape;
// a denying backend refuses Decrypter with the typed unsupported error.
func (s *suite) decryption(t *testing.T) {
	if !s.caps.Decryption {
		sh, ok := s.rsaShape()
		if !ok {
			sh, ok = s.firstShape()
		}
		if !ok {
			t.Fatal("conformance: no declared key shape to drive the Decryption denial")
		}
		attrs, _ := s.generate(t, sh, "nodecrypt")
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
	attrs, _ := s.generate(t, sh, "decrypt")
	dec, err := s.kp.Decrypter(s.ctx(t), attrs)
	if err != nil {
		t.Fatalf("conformance: Decrypter %s: %v", sh.name, err)
	}
	pub, ok := dec.Public().(*rsa.PublicKey)
	if !ok {
		t.Fatalf("conformance: Decrypter %s has a %T public key", sh.name, dec.Public())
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
	if string(got) != string(msg) {
		t.Fatalf("conformance: Decrypt %s returned %q, want %q", sh.name, got, msg)
	}
}

// keyRotation proves the KeyRotation capability: a claimed backend rotates
// a key and the key still signs or decrypts afterwards; a denying backend
// refuses RotateKey with the typed unsupported error.
func (s *suite) keyRotation(t *testing.T) {
	sh, ok := s.firstShape()
	if !ok {
		t.Fatal("conformance: no declared key shape to drive KeyRotation")
	}
	attrs, _ := s.generate(t, sh, "rotate")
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
	if _, err := s.kp.GetKey(s.ctx(t), attrs); err != nil {
		t.Fatalf("conformance: GetKey %s after RotateKey: %v", sh.name, err)
	}
	if s.caps.Signing {
		signer, err := s.kp.Signer(s.ctx(t), attrs)
		if err != nil {
			t.Fatalf("conformance: Signer %s after RotateKey: %v", sh.name, err)
		}
		if err := signAndVerify(signer); err != nil {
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
			if string(got) != string(msg) {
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
func (s *suite) sealing(t *testing.T) {
	sealer, implements := s.kp.(types.Sealer)
	if !s.caps.Sealing {
		if !implements || !sealer.CanSeal() {
			return
		}
		_, err := sealer.Seal(s.ctx(t), []byte("conformance"), nil)
		if !IsUnsupported(err) {
			t.Fatalf("conformance: Sealing is denied but Seal returned %v, want the typed unsupported error", err)
		}
		return
	}
	if !implements {
		t.Fatalf("conformance: Sealing is claimed but %T does not implement types.Sealer", s.kp)
	}
	if !sealer.CanSeal() {
		t.Fatal("conformance: Sealing is claimed but CanSeal reports false")
	}
	sh, ok := s.firstShape()
	if !ok {
		t.Fatal("conformance: no declared key shape to drive Sealing")
	}
	attrs, _ := s.generate(t, sh, "seal")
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
	if string(got) != string(msg) {
		t.Fatalf("conformance: Unseal returned %q, want %q", got, msg)
	}
	if len(sealed.Ciphertext) == 0 {
		t.Fatal("conformance: Seal returned an empty ciphertext")
	}
	tampered := *sealed
	tampered.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
	tampered.Ciphertext[len(tampered.Ciphertext)-1] ^= 0x01
	if _, err := sealer.Unseal(s.ctx(t), &tampered, &types.UnsealOptions{KeyAttributes: attrs}); err == nil {
		t.Fatal("conformance: Unseal accepted a tampered payload")
	}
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
// for another message; a denying backend declares no ML-DSA set and refuses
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
func mldsaPublicKey(alg types.QuantumAlgorithm, pub crypto.PublicKey) (*mldsa.PublicKey, error) {
	switch k := pub.(type) {
	case *mldsa.PublicKey:
		return k, nil
	case interface{ MLDSA() (*mldsa.PublicKey, error) }:
		return k.MLDSA()
	case interface{ Bytes() []byte }:
		params, err := mldsaParameters(alg)
		if err != nil {
			return nil, err
		}
		return mldsa.NewPublicKey(params, k.Bytes())
	}
	return nil, fmt.Errorf("a %T public key is not an ML-DSA key", pub)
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
			if string(got) != string(want) {
				t.Fatalf("conformance: Decapsulate %s recovered a different shared secret", alg)
			}
			tampered := append([]byte(nil), ct...)
			tampered[0] ^= 0x01
			if other, err := dec.Decapsulate(tampered); err == nil && string(other) == string(want) {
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
