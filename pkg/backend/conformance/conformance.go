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
// Under GODEBUG=fips140=only a declared shape the Go Cryptographic Module does
// not approve must be refused by a backend that computes in this process, and
// its case then runs in a child process outside that mode.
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
// A backend whose attestation is not an AttestationStatement that names the
// key by its public key sets Target.CheckAttestation.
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
	"maps"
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

	// CheckAttestation checks what AttestKey returned for the key and nonce
	// it was given. Nil selects CheckAttestationStatement; a backend whose
	// statement is another type, or whose signed data names the key by
	// digest, sets its own.
	CheckAttestation func(statement any, key crypto.PublicKey, nonce []byte) error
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

	checkAttestation func(statement any, key crypto.PublicKey, nonce []byte) error
}

// Run runs every section of the suite against target as subtests of t. Each
// section is named after the Capabilities field it proves.
//
// The Import section registers the deletion of a key before it calls
// ImportKey, so that a key an import stored before it failed is deleted too.
// DeleteKey of a key that was never stored must therefore return nil or
// backend.ErrKeyNotFound; any other error fails the run.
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

		checkAttestation: target.CheckAttestation,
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
	t.Run("ECIES", s.ecies)
	t.Run("Attestation", s.attestation)
	t.Run("HardwareBacked", s.hardwareBacked)
	t.Run("SecurityLevel", s.securityLevel)
}

// ctx returns a context bounded by the suite's per-call timeout.
func (s *suite) ctx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	t.Cleanup(cancel)
	return ctx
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

// x25519KeyShape is the X25519 key. Its only use is key agreement, so its key
// type is always the encryption one.
func (s *suite) x25519KeyShape() shape {
	return shape{
		name: x25519Name,
		attrs: func(cn string, _ types.KeyType) (*types.KeyAttributes, error) {
			return &types.KeyAttributes{
				CN:               cn,
				KeyType:          backend.KEY_TYPE_ENCRYPTION,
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

// generate creates a key of shape sh for keyType, deletes it when t ends,
// and returns its attributes and identity. The deletion is registered as soon
// as the backend reports success, before the key is checked, so a key a
// failing check rejects is still deleted from a live key service.
func (s *suite) generate(t *testing.T, sh shape, section string, keyType types.KeyType) (*types.KeyAttributes, crypto.PublicKey) {
	t.Helper()
	attrs, _, id := s.generateKey(t, sh, section, keyType)
	return attrs, id
}

// generateKey is generate that also returns the key as the backend returned
// it.
func (s *suite) generateKey(t *testing.T, sh shape, section string, keyType types.KeyType) (*types.KeyAttributes, any, crypto.PublicKey) {
	t.Helper()
	attrs, key, id, err := s.tryGenerate(t, sh, section, keyType)
	if err != nil {
		t.Fatalf("conformance: %v", err)
	}
	return attrs, key, id
}

// tryGenerate is generateKey for a shape the backend may refuse: it returns
// the refusal, a nil key and a key of another shape as an error.
func (s *suite) tryGenerate(t *testing.T, sh shape, section string, keyType types.KeyType) (*types.KeyAttributes, any, crypto.PublicKey, error) {
	t.Helper()
	attrs, err := sh.attrs(uniqueCN(t, section), keyType)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := s.create(s.ctx(t), sh, attrs)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%s %s: %w", sh.op("GenerateKey"), sh.name, err)
	}
	t.Cleanup(func() { s.cleanupKey(t, attrs) })
	if key == nil {
		return nil, nil, nil, fmt.Errorf("%s %s returned a nil key and no error", sh.op("GenerateKey"), sh.name)
	}
	id, err := sh.identity(key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%s %s: %w", sh.op("GenerateKey"), sh.name, err)
	}
	return attrs, key, id, nil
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

// publicHalf returns the public half of a key a backend generated.
func publicHalf(key crypto.PrivateKey) (crypto.PublicKey, error) {
	if k, ok := key.(interface{ Public() crypto.PublicKey }); ok {
		return k.Public(), nil
	}
	return nil, fmt.Errorf("key of type %T has no public half", key)
}

// samePublicKey reports whether two key identities are equal.
func samePublicKey(a, b crypto.PublicKey) bool {
	if k, ok := a.(*x25519.PublicKeyStorage); ok {
		// The wrapper has no Equal of its own.
		other, ok := b.(*x25519.PublicKeyStorage)
		return ok && k.PublicKey().Equal(other.PublicKey())
	}
	if k, ok := b.(interface {
		MLDSA() (*mldsa.PublicKey, error)
	}); ok {
		// A backend's own ML-DSA type, as mldsaPublicKey accepts it.
		key, err := k.MLDSA()
		if err != nil || key == nil {
			return false
		}
		b = key
	}
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// keys proves the Keys capability: every backend generates, reads, lists
// and deletes a key of each declared shape, asymmetric, post-quantum,
// symmetric or X25519, and reports a missing key with backend.ErrKeyNotFound. The key
// read must be the key generated: by its identity, or by use when it is a
// symmetric key that does not show its bytes.
func (s *suite) keys(t *testing.T) {
	if !s.caps.Keys {
		t.Fatal("conformance: Capabilities().Keys is false; every key backend stores keys")
	}
	shapes := s.shapes()
	if len(shapes) == 0 {
		t.Fatal("conformance: Capabilities() declares no key shape the suite can generate")
	}

	t.Run("MissingKey", func(t *testing.T) {
		sh := shapes[0]
		attrs, err := sh.attrs(uniqueCN(t, "missing"), backend.KEY_TYPE_TLS)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.read(s.ctx(t), sh, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
			t.Fatalf("conformance: %s of a key never created: got %v, want backend.ErrKeyNotFound", sh.op("GetKey"), err)
		}
	})

	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			// A symmetric key runs its algorithm here only when it is opaque,
			// or when the backend sets up the cipher as it creates the key.
			if sh.symmetric == "" && !s.runsHere(t, sh) {
				return
			}
			get := sh.op("GetKey")
			attrs, _, id, err := s.tryGenerate(t, sh, "keys", backend.KEY_TYPE_TLS)
			if err != nil && governed(sh) {
				s.checkAnswer(t, sh, err)
				return
			}
			if err != nil {
				t.Fatalf("conformance: %v", err)
			}
			var generated types.SymmetricEncrypter
			if isOpaque(id) {
				if !s.runsHere(t, sh) {
					return
				}
				if generated, err = s.encrypter(t, attrs); err != nil {
					t.Fatalf("conformance: after %s: %v", sh.op("GenerateKey"), err)
				}
			}

			got, err := s.read(s.ctx(t), sh, attrs)
			if err != nil {
				t.Fatalf("conformance: %s %s after %s: %v", get, sh.name, sh.op("GenerateKey"), err)
			}
			if !samePublicKey(id, got) {
				t.Fatalf("conformance: %s %s returned a different key from %s", get, sh.name, sh.op("GenerateKey"))
			}
			if isOpaque(id) {
				if err := s.sameKeyByUse(t, sh, attrs, generated); err != nil {
					t.Fatalf("conformance: %s after %s: %v", sh.name, get, err)
				}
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
			if _, err := s.read(s.ctx(t), sh, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
				t.Fatalf("conformance: %s %s after DeleteKey: got %v, want backend.ErrKeyNotFound", get, sh.name, err)
			}
		})
	}
}

// checkShape reports an error when pub is not of the shape named.
func checkShape(name string, pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if want := fmt.Sprintf("RSA-%d", k.N.BitLen()); want != name {
			return fmt.Errorf("generated %s, want %s", want, name)
		}
	case *ecdsa.PublicKey:
		if want := "ECDSA-" + k.Curve.Params().Name; want != name {
			return fmt.Errorf("generated %s, want %s", want, name)
		}
	case ed25519.PublicKey:
		if name != "Ed25519" {
			return fmt.Errorf("generated Ed25519, want %s", name)
		}
	case *x25519.PublicKeyStorage:
		if name != "X25519" {
			return fmt.Errorf("generated X25519, want %s", name)
		}
	case *ecdh.PublicKey:
		if name != "X25519" || k.Curve() != ecdh.X25519() {
			return fmt.Errorf("generated a %s key-agreement key, want %s", k.Curve(), name)
		}
	default:
		return fmt.Errorf("generated a %T public key, want %s", pub, name)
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
// every declared asymmetric shape, or with every declared ML-DSA set when it
// has no other signing key, and the signature verifies under the public key; a
// denying backend refuses Signer with the typed unsupported error.
func (s *suite) signing(t *testing.T) {
	if !s.caps.Signing {
		sh, ok := s.anyShape()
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
	shapes := s.asymmetricShapes()
	if len(shapes) == 0 {
		shapes = s.quantumShapes(s.caps.KeyAlgorithms.MLDSA)
	}
	if len(shapes) == 0 {
		t.Fatal("conformance: Signing is claimed but KeyAlgorithms declares no key shape that signs")
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			attrs, id := s.generate(t, sh, "sign", backend.KEY_TYPE_SIGNING)
			if err := s.use(t, sh, attrs, id); err != nil {
				t.Fatalf("conformance: %s: %v", sh.name, err)
			}
		})
	}
}

// signAndVerify signs a fixed message with signer, of a key of shape sh, and
// verifies the signature under want, the identity of the key the caller asked
// to sign with: a signer of some other key fails, whatever public key it
// reports. The signer gets a copy of the message or digest, so that it cannot
// change what its signature is checked over. An ECDSA digest uses the hash its curve's size pairs with (SHA-256
// for P-256, SHA-384 for P-384, SHA-512 for P-521), which a key service that
// fixes the hash per curve requires.
func signAndVerify(sh shape, signer crypto.Signer, want crypto.PublicKey) error {
	got, err := sh.identity(signer)
	if err != nil {
		return fmt.Errorf("the signer's key: %w", err)
	}
	if !samePublicKey(want, got) {
		return errors.New("the signer reports a public key other than the requested key's")
	}
	msg := []byte("go-xkms backend conformance")
	switch pub := want.(type) {
	case ed25519.PublicKey:
		sig, err := signer.Sign(rand.Reader, bytes.Clone(msg), crypto.Hash(0))
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		if !ed25519.Verify(pub, msg, sig) {
			return errors.New("the Ed25519 signature does not verify under the requested key")
		}
	case *mldsa.PublicKey:
		sig, err := signer.Sign(rand.Reader, bytes.Clone(msg), crypto.Hash(0))
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		if err := mldsa.Verify(pub, msg, sig, nil); err != nil {
			return fmt.Errorf("the ML-DSA signature does not verify under the requested key: %w", err)
		}
		if err := mldsa.Verify(pub, []byte("another message"), sig, nil); err == nil {
			return errors.New("the ML-DSA signature verifies for another message")
		}
	case *ecdsa.PublicKey:
		hash := ecdsaHash(pub)
		digest := digestOf(hash, msg)
		sig, err := signer.Sign(rand.Reader, bytes.Clone(digest), hash)
		if err != nil {
			return fmt.Errorf("sign with %s: %w", hash, err)
		}
		if !ecdsa.VerifyASN1(pub, digest, sig) {
			return errors.New("the ECDSA signature does not verify under the requested key")
		}
	case *rsa.PublicKey:
		digest := digestOf(crypto.SHA256, msg)
		sig, err := signer.Sign(rand.Reader, bytes.Clone(digest), crypto.SHA256)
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
// an RSA-OAEP ciphertext made under the public key GenerateKey returned for
// an encryption key of a declared RSA shape, and its Decrypter reports that
// key; a denying backend refuses Decrypter with the typed unsupported error.
func (s *suite) decryption(t *testing.T) {
	if !s.caps.Decryption {
		sh, ok := s.rsaShape()
		if !ok {
			sh, ok = s.anyShape()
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
	attrs, _, id, err := s.tryGenerate(t, sh, "decrypt", backend.KEY_TYPE_ENCRYPTION)
	if err != nil {
		return err
	}
	pub, ok := id.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("GenerateKey %s returned a %T public key", sh.name, id)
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
// a key to new key material, so reading it afterwards returns a different key
// of the same shape that still does its work; a denying backend refuses
// RotateKey with the typed unsupported error. A claimed backend also rotates
// a key of every ML-KEM set it declares, whose work is decapsulation.
func (s *suite) keyRotation(t *testing.T) {
	sh, ok := s.anyShape()
	if !ok {
		t.Fatal("conformance: no declared key shape to drive KeyRotation")
	}
	s.rotate(t, sh)
	if !s.caps.KeyRotation {
		return
	}
	for _, kem := range s.quantumShapes(s.caps.KeyAlgorithms.MLKEM) {
		if kem.name == sh.name {
			continue
		}
		t.Run(kem.name, func(t *testing.T) { s.rotate(t, kem) })
	}
}

// rotate drives RotateKey for a key of shape sh.
func (s *suite) rotate(t *testing.T, sh shape) {
	t.Helper()
	attrs, before := s.generate(t, sh, "rotate", backend.KEY_TYPE_SIGNING)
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
	after, err := s.read(s.ctx(t), sh, attrs)
	if err != nil {
		t.Fatalf("conformance: %s %s after RotateKey: %v", sh.op("GetKey"), sh.name, err)
	}
	if isOpaque(before) || isOpaque(after) {
		t.Fatalf("conformance: KeyRotation is claimed but the %s key does not show its bytes, so nothing shows the rotation changed it", sh.name)
	}
	if samePublicKey(before, after) {
		t.Fatalf("conformance: RotateKey %s left the key unchanged: %s returns the key from before the rotation", sh.name, sh.op("GetKey"))
	}
	if err := s.use(t, sh, attrs, after); err != nil {
		t.Fatalf("conformance: %s after RotateKey: %v", sh.name, err)
	}
}

// symmetricEncryption proves the SymmetricEncryption capability: a claimed
// backend implements types.SymmetricKeyProvider and round-trips every
// declared symmetric algorithm, refusing a tampered ciphertext; a denying
// backend declares no symmetric algorithm and, when it implements the
// interface, refuses GenerateSymmetricKey with the typed unsupported error.
func (s *suite) symmetricEncryption(t *testing.T) {
	_, implements := s.kp.(types.SymmetricKeyProvider)
	if !s.caps.SymmetricEncryption {
		if algs := s.caps.KeyAlgorithms.Symmetric; len(algs) > 0 {
			t.Fatalf("conformance: SymmetricEncryption is denied but KeyAlgorithms declares symmetric %v", algs)
		}
		if !implements {
			return
		}
		_, _, _, err := s.tryGenerate(t, s.symmetricShape(types.SymmetricAES256GCM), "symmetric", backend.KEY_TYPE_SECRET)
		if !IsUnsupported(err) {
			t.Fatalf("conformance: SymmetricEncryption is denied but GenerateSymmetricKey returned %v, want the typed unsupported error", err)
		}
		return
	}
	if !implements {
		t.Fatalf("conformance: SymmetricEncryption is claimed but %T does not implement types.SymmetricKeyProvider", s.kp)
	}
	if len(s.caps.KeyAlgorithms.Symmetric) == 0 {
		t.Fatal("conformance: SymmetricEncryption is claimed but KeyAlgorithms declares no symmetric algorithm")
	}
	for _, alg := range s.caps.KeyAlgorithms.Symmetric {
		t.Run(string(alg), func(t *testing.T) {
			if !s.runsHere(t, s.symmetricShape(alg)) {
				return
			}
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
	attrs, _, _, err := s.tryGenerate(t, s.symmetricShape(alg), "symmetric", backend.KEY_TYPE_SECRET)
	if err != nil {
		return err
	}
	return s.roundTrip(t, attrs)
}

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
	// Seal and Unseal each get a copy: the plaintext and the sealed data are
	// read again below.
	sealed, err := sealer.Seal(s.ctx(t), bytes.Clone(msg), &types.SealOptions{KeyAttributes: attrs})
	if err != nil {
		t.Fatalf("conformance: Seal: %v", err)
	}
	if sealed == nil {
		t.Fatal("conformance: Seal returned nil sealed data and no error")
	}
	got, err := sealer.Unseal(s.ctx(t), cloneSealed(sealed), &types.UnsealOptions{KeyAttributes: attrs})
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
		shapes := s.symmetricShapes()
		if len(shapes) == 0 {
			t.Fatalf("conformance: Target.SealKey is SealKeySymmetric but %T claims and declares no symmetric algorithm it can generate", s.kp)
		}
		attrs, _ := s.generate(t, shapes[0], "seal", backend.KEY_TYPE_SECRET)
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

// cloneSealed returns a copy of sealed that shares no byte with it.
func cloneSealed(sealed *types.SealedData) *types.SealedData {
	c := *sealed
	c.Ciphertext = bytes.Clone(sealed.Ciphertext)
	c.Nonce = bytes.Clone(sealed.Nonce)
	c.Tag = bytes.Clone(sealed.Tag)
	c.WrappedDEK = bytes.Clone(sealed.WrappedDEK)
	c.TPMPublic = bytes.Clone(sealed.TPMPublic)
	c.TPMPrivate = bytes.Clone(sealed.TPMPrivate)
	c.Metadata = cloneMetadata(sealed.Metadata)
	return &c
}

// cloneMetadata returns a copy of metadata that shares no byte with it.
func cloneMetadata(metadata map[string][]byte) map[string][]byte {
	c := maps.Clone(metadata)
	for name, value := range c {
		c[name] = bytes.Clone(value)
	}
	return c
}

// tamperSealed returns a copy of sealed with the last byte of its field
// named flipped.
func tamperSealed(sealed *types.SealedData, field string) *types.SealedData {
	c := cloneSealed(sealed)
	flip := func(b []byte) { b[len(b)-1] ^= 0x01 }
	switch field {
	case "Ciphertext":
		flip(c.Ciphertext)
	case "Nonce":
		flip(c.Nonce)
	case "Tag":
		flip(c.Tag)
	case "WrappedDEK":
		flip(c.WrappedDEK)
	case "TPMPublic":
		flip(c.TPMPublic)
	case "TPMPrivate":
		flip(c.TPMPrivate)
	}
	return c
}

// Decapsulator is the private half of an ML-KEM key a backend returns from
// GenerateKey or GetKey: it recovers the shared secret of a ciphertext made
// under the key's public half.
type Decapsulator interface {
	Decapsulate(ciphertext []byte) (sharedSecret []byte, err error)
}

// quantumSigning proves the QuantumSigning capability: a claimed backend
// generates an ML-DSA key of each declared set, of which there is at
// least one, and its Signer's signature verifies under FIPS 204 and fails
// for another message. The Signer signs under the context *mldsa.Options
// carries and refuses options that name a hash (see checkMLDSAOptions). A
// denying backend declares no ML-DSA set and refuses to generate an ML-DSA
// key with the typed unsupported error.
func (s *suite) quantumSigning(t *testing.T) {
	algs := s.caps.KeyAlgorithms.MLDSA
	if !s.caps.QuantumSigning {
		if len(algs) > 0 {
			t.Fatalf("conformance: QuantumSigning is denied but KeyAlgorithms declares ML-DSA %v", algs)
		}
		alg := types.QuantumAlgorithmMLDSA65
		_, _, _, err := s.tryGenerate(t, s.quantumShape(alg), "nomldsa", backend.KEY_TYPE_TLS)
		if !IsUnsupported(err) {
			t.Fatalf("conformance: QuantumSigning is denied but GenerateKey %s returned %v, want the typed unsupported error", alg, err)
		}
		return
	}
	if len(algs) == 0 {
		t.Fatalf("conformance: QuantumSigning is claimed but KeyAlgorithms.MLDSA declares none of %v", mldsaShapes)
	}
	for _, sh := range s.quantumShapes(algs) {
		t.Run(sh.name, func(t *testing.T) {
			attrs, id := s.generate(t, sh, "mldsa", backend.KEY_TYPE_TLS)
			if err := s.use(t, sh, attrs, id); err != nil {
				t.Fatalf("conformance: %v", err)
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

// checkMLDSAOptions proves signer, of an ML-DSA key of the set alg whose
// public half is pub, honours its options: it signs under the context
// *mldsa.Options carries, so that the signature verifies under no other, and
// it refuses a digest with options that name a hash.
func checkMLDSAOptions(t *testing.T, alg types.QuantumAlgorithm, signer crypto.Signer, pub *mldsa.PublicKey) {
	t.Helper()
	msg := []byte("go-xkms backend conformance")
	const inContext = "go-xkms conformance"
	// The signer gets a message and options of its own: one that changed them
	// would otherwise choose what its signature is checked over and under.
	sig, err := signer.Sign(rand.Reader, bytes.Clone(msg), &mldsa.Options{Context: inContext})
	if err != nil {
		t.Fatalf("conformance: Sign %s with a context: %v", alg, err)
	}
	if err := mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: inContext}); err != nil {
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
}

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
		_, _, _, err := s.tryGenerate(t, s.quantumShape(alg), "nomlkem", backend.KEY_TYPE_ENCRYPTION)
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
	_, key, id, err := s.tryGenerate(t, s.quantumShape(alg), "mlkem", backend.KEY_TYPE_ENCRYPTION)
	if err != nil {
		return err
	}
	dec, ok := key.(Decapsulator)
	if !ok {
		return fmt.Errorf("the %s key of type %T cannot decapsulate", alg, key)
	}
	return checkDecapsulation(alg, id, dec)
}

// checkDecapsulation reports an error unless dec recovers the shared secret
// of a ciphertext made under pub, a key of the parameter set alg, and does
// not recover it from a tampered one.
func checkDecapsulation(alg types.QuantumAlgorithm, pub crypto.PublicKey, dec Decapsulator) error {
	ct, want, err := mlkemEncapsulate(alg, pub)
	if err != nil {
		return fmt.Errorf("encapsulate under the %s public key: %w", alg, err)
	}
	// The tampered ciphertext is made from ct after this call.
	got, err := dec.Decapsulate(bytes.Clone(ct))
	if err != nil {
		return fmt.Errorf("decapsulate with the %s key: %w", alg, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("decapsulating with the %s key recovered a different shared secret", alg)
	}
	tampered := bytes.Clone(ct)
	tampered[0] ^= 0x01
	if other, err := dec.Decapsulate(tampered); err == nil && bytes.Equal(other, want) {
		return fmt.Errorf("decapsulating with the %s key recovered the shared secret from a tampered ciphertext", alg)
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
// undeclared. An undeclared shape is attempted as it is in FIPS mode too: any
// refusal is right for it.
func (s *suite) keyAlgorithms(t *testing.T) {
	algs := s.caps.KeyAlgorithms
	t.Run("RSAKeySizes", func(t *testing.T) {
		checkField(t, "RSAKeySizes", rsaShapes, algs.RSAKeySizes, func(t *testing.T, size int) (string, error) {
			sh := s.rsaKeyShape(size)
			return sh.name, s.rsaRoundTrip(t, sh, slices.Contains(algs.RSAKeySizes, size))
		})
	})
	t.Run("ECDSACurves", func(t *testing.T) {
		checkField(t, "ECDSACurves", ecdsaShapes, algs.ECDSACurves, func(t *testing.T, curve string) (string, error) {
			sh := s.ecdsaKeyShape(curve)
			return sh.name, s.curveRoundTrip(t, sh, slices.Contains(algs.ECDSACurves, curve))
		})
	})
	t.Run("Ed25519", func(t *testing.T) {
		checkFlag(t, "Ed25519", algs.Ed25519, func(t *testing.T) error {
			return s.signRoundTrip(t, s.ed25519KeyShape(), backend.KEY_TYPE_SIGNING)
		})
	})
	t.Run("X25519", func(t *testing.T) {
		if algs.X25519 && !s.runsHere(t, s.x25519KeyShape()) {
			return
		}
		checkFlag(t, "X25519", algs.X25519, s.x25519RoundTrip)
	})
	t.Run("Symmetric", func(t *testing.T) {
		checkField(t, "Symmetric", symmetricShapes, algs.Symmetric, func(t *testing.T, alg types.SymmetricAlgorithm) (string, error) {
			if slices.Contains(algs.Symmetric, alg) && !s.runsHere(t, s.symmetricShape(alg)) {
				return string(alg), nil
			}
			return string(alg), s.symmetricRoundTrip(t, alg)
		})
	})
	t.Run("MLDSA", func(t *testing.T) {
		checkField(t, "MLDSA", mldsaShapes, algs.MLDSA, func(t *testing.T, alg types.QuantumAlgorithm) (string, error) {
			return string(alg), s.signRoundTrip(t, s.quantumShape(alg), backend.KEY_TYPE_TLS)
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

// signRoundTrip generates a key of shape sh for keyType and verifies its
// Signer's signature under the generated public key.
func (s *suite) signRoundTrip(t *testing.T, sh shape, keyType types.KeyType) error {
	t.Helper()
	attrs, _, id, err := s.tryGenerate(t, sh, "shape", keyType)
	if err != nil {
		return err
	}
	signer, err := s.kp.Signer(s.ctx(t), attrs)
	if err != nil {
		return fmt.Errorf("signer %s: %w", sh.name, err)
	}
	return signAndVerify(sh, signer, id)
}

// rsaRoundTrip proves an RSA key size by the operations a key of it is for. A
// declared size runs each of Signing and Decryption the backend claims and
// fails when one of them fails, or when neither is claimed. An undeclared size
// attempts both and works when one of them does.
func (s *suite) rsaRoundTrip(t *testing.T, sh shape, declared bool) error {
	t.Helper()
	sign := func() error { return s.signRoundTrip(t, sh, backend.KEY_TYPE_SIGNING) }
	decrypt := func() error { return s.oaepRoundTrip(t, sh) }
	if !declared {
		signErr := sign()
		if signErr == nil {
			return nil
		}
		decryptErr := decrypt()
		if decryptErr == nil {
			return nil
		}
		return errors.Join(signErr, decryptErr)
	}
	if !s.caps.Signing && !s.caps.Decryption {
		return errors.New("neither Signing nor Decryption is claimed, so no operation uses it")
	}
	var errs []error
	if s.caps.Signing {
		errs = append(errs, sign())
	}
	if s.caps.Decryption {
		errs = append(errs, decrypt())
	}
	return errors.Join(errs...)
}

// curveRoundTrip proves an ECDSA curve by the operations a key on it is for. A
// declared curve is proved by the one the backend claims: a backend that claims
// Signing signs on it, and key agreement does not stand in for a signature that
// fails; one that denies Signing agrees a secret with an encryption key. An
// undeclared curve attempts both and works when one of them does.
func (s *suite) curveRoundTrip(t *testing.T, sh shape, declared bool) error {
	t.Helper()
	sign := func() error { return s.signRoundTrip(t, sh, backend.KEY_TYPE_SIGNING) }
	agree := func() error {
		attrs, _, id, err := s.tryGenerate(t, sh, "shape", backend.KEY_TYPE_ENCRYPTION)
		if err != nil {
			return err
		}
		return s.agree(t, sh, attrs, id)
	}
	if !declared {
		signErr := sign()
		if signErr == nil {
			return nil
		}
		agreeErr := agree()
		if agreeErr == nil {
			return nil
		}
		return errors.Join(signErr, agreeErr)
	}
	if s.caps.Signing {
		return sign()
	}
	return agree()
}

// x25519RoundTrip runs x25519BothWays, then derives with a key made outside
// the backend the secret crypto/ecdh computes for that peer, so an answer
// that is only consistent with itself fails.
func (s *suite) x25519RoundTrip(t *testing.T) error {
	t.Helper()
	agreement, attrs, pub, err := s.x25519BothWays(t)
	if err != nil {
		return err
	}
	peerPub, want, err := x25519Peer(pub)
	if err != nil {
		return err
	}
	got, err := agreement.DeriveSharedSecret(s.ctx(t), attrs, peerPub)
	if err != nil {
		return fmt.Errorf("DeriveSharedSecret X25519 with an outside peer: %w", err)
	}
	if !bytes.Equal(got, want) {
		return errors.New("DeriveSharedSecret X25519 derives a secret other than the outside peer's")
	}
	return nil
}

// x25519BothWays generates two X25519 keys and derives the same shared secret
// in both directions through types.KeyAgreement. It computes nothing on X25519
// itself. It returns the backend's key agreement, and the attributes and the
// public half of the first key.
func (s *suite) x25519BothWays(t *testing.T) (types.KeyAgreement, *types.KeyAttributes, crypto.PublicKey, error) {
	t.Helper()
	agreement, ok := s.kp.(types.KeyAgreement)
	if !ok {
		return nil, nil, nil, fmt.Errorf("%T does not implement types.KeyAgreement", s.kp)
	}
	var attrs [2]*types.KeyAttributes
	var pubs [2]crypto.PublicKey
	for i := range attrs {
		a, _, pub, err := s.tryGenerate(t, s.x25519KeyShape(), "x25519", backend.KEY_TYPE_ENCRYPTION)
		if err != nil {
			return nil, nil, nil, err
		}
		attrs[i], pubs[i] = a, pub
	}
	first, err := agreement.DeriveSharedSecret(s.ctx(t), attrs[0], pubs[1])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("DeriveSharedSecret X25519: %w", err)
	}
	second, err := agreement.DeriveSharedSecret(s.ctx(t), attrs[1], pubs[0])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("DeriveSharedSecret X25519 in the other direction: %w", err)
	}
	if !bytes.Equal(first, second) {
		return nil, nil, nil, errors.New("DeriveSharedSecret X25519 derives different secrets in the two directions")
	}
	return agreement, attrs[0], pubs[0], nil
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
