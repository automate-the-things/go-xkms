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

package conformance

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// shape is one key shape the backend declares in Capabilities().KeyAlgorithms.
type shape struct {
	name  string
	attrs func(cn string, keyType types.KeyType) (*types.KeyAttributes, error)

	// quantum is the parameter set of an ML-DSA or ML-KEM shape, and
	// symmetric the algorithm of a symmetric one; both are empty for an
	// asymmetric shape.
	quantum   types.QuantumAlgorithm
	symmetric types.SymmetricAlgorithm
}

// shapes lists every key shape the backend declares and the suite drives:
// the asymmetric ones, the ML-DSA and ML-KEM sets, then the symmetric
// algorithms of a backend that claims SymmetricEncryption.
func (s *suite) shapes() []shape {
	shapes := append(s.asymmetricShapes(), s.quantumShapes(s.caps.KeyAlgorithms.MLDSA)...)
	shapes = append(shapes, s.quantumShapes(s.caps.KeyAlgorithms.MLKEM)...)
	return append(shapes, s.symmetricShapes()...)
}

// quantumShapes returns the shapes of the declared parameter sets algs.
func (s *suite) quantumShapes(algs []types.QuantumAlgorithm) []shape {
	var shapes []shape
	for _, alg := range algs {
		shapes = append(shapes, shape{
			name:    string(alg),
			quantum: alg,
			attrs: func(cn string, keyType types.KeyType) (*types.KeyAttributes, error) {
				if alg.IsKEM() {
					// A backend that fixes a key's usage at creation takes no
					// other type for an encapsulation key.
					keyType = backend.KEY_TYPE_ENCRYPTION
				}
				return &types.KeyAttributes{
					CN:                cn,
					KeyType:           keyType,
					StoreType:         s.storeType,
					QuantumAttributes: &types.QuantumAttributes{Algorithm: alg},
				}, nil
			},
		})
	}
	return shapes
}

// symmetricShapes lists the declared symmetric algorithms, or none when the
// backend denies SymmetricEncryption or cannot generate a symmetric key; the
// SymmetricEncryption section reports the latter.
func (s *suite) symmetricShapes() []shape {
	if _, ok := s.kp.(types.SymmetricKeyProvider); !ok || !s.caps.SymmetricEncryption {
		return nil
	}
	var shapes []shape
	for _, alg := range s.caps.KeyAlgorithms.Symmetric {
		shapes = append(shapes, shape{
			name:      string(alg),
			symmetric: alg,
			attrs: func(cn string, _ types.KeyType) (*types.KeyAttributes, error) {
				return &types.KeyAttributes{
					CN:                 cn,
					KeyType:            backend.KEY_TYPE_SECRET,
					StoreType:          s.storeType,
					SymmetricAlgorithm: alg,
				}, nil
			},
		})
	}
	return shapes
}

// anyShape returns the shape that drives a section which needs a key of
// whichever kind the backend holds: the cheapest asymmetric shape, else the
// first ML-DSA, ML-KEM or symmetric one.
func (s *suite) anyShape() (shape, bool) {
	if sh, ok := s.firstShape(); ok {
		return sh, true
	}
	if shapes := s.shapes(); len(shapes) > 0 {
		return shapes[0], true
	}
	return shape{}, false
}

// op names the provider method that does op for keys of this shape:
// GetKey is GetSymmetricKey for a symmetric one.
func (sh shape) op(name string) string {
	if sh.symmetric == "" {
		return name
	}
	return strings.Replace(name, "Key", "SymmetricKey", 1)
}

// identity returns what tells key apart from every other key of its shape:
// its public half, or a digest of a symmetric key's bytes. A key of another
// shape is an error.
func (sh shape) identity(key any) (crypto.PublicKey, error) {
	if sh.symmetric != "" {
		k, ok := key.(types.SymmetricKey)
		if !ok {
			return nil, fmt.Errorf("a %T is not a symmetric key", key)
		}
		return identifySymmetric(sh.symmetric, k)
	}
	pub, err := publicHalf(key)
	if err != nil {
		return nil, err
	}
	if sh.quantum == "" {
		return pub, checkShape(sh.name, pub)
	}
	var id crypto.PublicKey
	if sh.quantum.IsSignature() {
		id, err = mldsaPublicKey(sh.quantum, pub)
	} else {
		id, err = mlkemPublicKey(sh.quantum, pub)
	}
	if err != nil {
		return nil, fmt.Errorf("%s public key: %w", sh.quantum, err)
	}
	return id, nil
}

// publicHalf returns the public half of a private key the backend returned.
func publicHalf(key any) (crypto.PublicKey, error) {
	k, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok {
		return nil, fmt.Errorf("a key of type %T has no public half", key)
	}
	return k.Public(), nil
}

// encapsulationKey identifies an ML-KEM key by its encoded public half.
type encapsulationKey struct {
	alg     types.QuantumAlgorithm
	encoded string
}

// Equal reports whether x is the same encapsulation key.
func (k encapsulationKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(encapsulationKey)
	return ok && k == other
}

// mlkemPublicKey returns the identity of pub, which must encode a FIPS 203
// encapsulation key of the parameter set alg.
func mlkemPublicKey(alg types.QuantumAlgorithm, pub crypto.PublicKey) (crypto.PublicKey, error) {
	enc, ok := pub.(interface{ Bytes() []byte })
	if !ok {
		return nil, fmt.Errorf("a %T public key does not encode itself", pub)
	}
	var err error
	switch alg {
	case types.QuantumAlgorithmMLKEM768:
		_, err = mlkem.NewEncapsulationKey768(enc.Bytes())
	case types.QuantumAlgorithmMLKEM1024:
		_, err = mlkem.NewEncapsulationKey1024(enc.Bytes())
	default:
		err = fmt.Errorf("%q is not an ML-KEM parameter set the suite drives", alg)
	}
	if err != nil {
		return nil, err
	}
	return encapsulationKey{alg: alg, encoded: string(enc.Bytes())}, nil
}

// secretID identifies a symmetric key by a digest of its bytes, so the
// suite keeps no copy of the key. A key that refuses to show its bytes, as a
// hardware key does, is opaque and equals every other opaque key of its
// algorithm.
type secretID struct {
	alg    string
	sum    [sha256.Size]byte
	opaque bool
}

// Equal reports whether x identifies the same symmetric key.
func (k secretID) Equal(x crypto.PublicKey) bool {
	other, ok := x.(secretID)
	return ok && k == other
}

// isOpaque reports whether id cannot tell its key from another of its shape.
func isOpaque(id crypto.PublicKey) bool {
	k, ok := id.(secretID)
	return ok && k.opaque
}

// identifySecret identifies the symmetric key of algorithm alg whose bytes
// are raw.
func identifySecret(alg types.SymmetricAlgorithm, raw []byte) (crypto.PublicKey, error) {
	if len(raw)*8 != alg.KeySize() {
		return nil, fmt.Errorf("the key holds %d bits, want %d for %s", len(raw)*8, alg.KeySize(), alg)
	}
	return secretID{alg: string(alg), sum: sha256.Sum256(raw)}, nil
}

// identifySymmetric identifies key, which must be of algorithm alg.
func identifySymmetric(alg types.SymmetricAlgorithm, key types.SymmetricKey) (crypto.PublicKey, error) {
	if key.Algorithm() != string(alg) || key.KeySize() != alg.KeySize() {
		return nil, fmt.Errorf("the key is %s of %d bits, want %s of %d", key.Algorithm(), key.KeySize(), alg, alg.KeySize())
	}
	raw, err := key.Raw()
	if IsUnsupported(err) {
		return secretID{alg: string(alg), opaque: true}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the %s key: %w", alg, err)
	}
	defer secure.Wipe(raw)
	return identifySecret(alg, raw)
}

// create asks the backend for a new key named attrs of shape sh.
func (s *suite) create(ctx context.Context, sh shape, attrs *types.KeyAttributes) (any, error) {
	if sh.symmetric == "" {
		return s.kp.GenerateKey(ctx, attrs)
	}
	skp, ok := s.kp.(types.SymmetricKeyProvider)
	if !ok {
		return nil, fmt.Errorf("%T does not implement types.SymmetricKeyProvider", s.kp)
	}
	return skp.GenerateSymmetricKey(ctx, attrs)
}

// read returns the identity of the key the backend holds under attrs. An
// error of the backend's is returned as it is.
func (s *suite) read(ctx context.Context, sh shape, attrs *types.KeyAttributes) (crypto.PublicKey, error) {
	if sh.symmetric == "" {
		key, err := s.kp.GetKey(ctx, attrs)
		if err != nil {
			return nil, err
		}
		return sh.identity(key)
	}
	skp, ok := s.kp.(types.SymmetricKeyProvider)
	if !ok {
		return nil, fmt.Errorf("%T does not implement types.SymmetricKeyProvider", s.kp)
	}
	key, err := skp.GetSymmetricKey(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return sh.identity(key)
}

// use proves the key named attrs, whose identity is want, does the work its
// shape is for: a symmetric key encrypts and decrypts, and a signing key of
// a backend that claims signing signs. Other keys pass unused.
func (s *suite) use(t *testing.T, sh shape, attrs *types.KeyAttributes, want crypto.PublicKey) error {
	t.Helper()
	switch {
	case sh.symmetric != "":
		return s.roundTrip(t, attrs)
	case sh.quantum.IsKEM():
		return nil
	case sh.quantum == "" && !s.caps.Signing:
		return nil
	case sh.quantum.IsSignature() && !s.caps.QuantumSigning && !s.caps.Signing:
		return nil
	}
	signer, err := s.kp.Signer(s.ctx(t), attrs)
	if err != nil {
		return fmt.Errorf("Signer %s: %w", sh.name, err)
	}
	return signAndVerify(sh, signer, want)
}

// roundTrip encrypts and decrypts a message under the symmetric key named
// attrs, and checks that a tampered ciphertext is refused.
func (s *suite) roundTrip(t *testing.T, attrs *types.KeyAttributes) error {
	t.Helper()
	alg := attrs.SymmetricAlgorithm
	skp, ok := s.kp.(types.SymmetricKeyProvider)
	if !ok {
		return fmt.Errorf("%T does not implement types.SymmetricKeyProvider", s.kp)
	}
	enc, err := skp.SymmetricEncrypter(s.ctx(t), attrs)
	if err != nil {
		return fmt.Errorf("SymmetricEncrypter %s: %w", alg, err)
	}
	msg := []byte("go-xkms backend conformance")
	aad := []byte("conformance-aad")
	sealed, err := enc.Encrypt(msg, &types.EncryptOptions{AdditionalData: aad})
	if err != nil {
		return fmt.Errorf("Encrypt %s: %w", alg, err)
	}
	if sealed == nil || len(sealed.Ciphertext) == 0 {
		return fmt.Errorf("Encrypt %s returned no ciphertext and no error", alg)
	}
	got, err := enc.Decrypt(sealed, &types.DecryptOptions{AdditionalData: aad})
	if err != nil {
		return fmt.Errorf("Decrypt %s: %w", alg, err)
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("Decrypt %s returned %q, want %q", alg, got, msg)
	}
	tampered := *sealed
	tampered.Ciphertext = bytes.Clone(sealed.Ciphertext)
	tampered.Ciphertext[0] ^= 0x01
	if _, err := enc.Decrypt(&tampered, &types.DecryptOptions{AdditionalData: aad}); err == nil {
		return fmt.Errorf("Decrypt %s accepted a tampered ciphertext", alg)
	}
	return nil
}

// errNoPortableEncoding reports a shape the Import and Export sections have
// no key-material encoding for.
var errNoPortableEncoding = errors.New("the suite has no portable encoding for this key shape")

// newSecret generates, outside the backend, the bytes of a symmetric key.
func newSecret(alg types.SymmetricAlgorithm) ([]byte, error) {
	raw := make([]byte, alg.KeySize()/8)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate a %s key: %w", alg, err)
	}
	return raw, nil
}
