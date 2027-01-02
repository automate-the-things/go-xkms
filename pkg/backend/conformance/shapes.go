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
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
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

// x25519Name names the X25519 shape.
const x25519Name = "X25519"

// runsHere reports whether the case t of the declared shape sh runs in this
// process. It is false only for a non-approved shape under
// GODEBUG=fips140=only: runsHere has then checked how the backend answers in
// that mode and run the case again in a child process outside it, and the
// caller returns.
//
// What the answer must be depends on where the backend computes. The module
// governs this process alone, so a backend that computes here must return the
// module's refusal of that algorithm: success would mean the algorithm ran
// around the module. A PKCS#11 token, a TPM, a phone or a key service computes
// elsewhere, under its own validation, and may succeed; it may also meet the
// refusal, where its client handles the key in this process. Any other error
// fails the case for both kinds. Both repeat the case outside the mode,
// because the suite's own half of an X25519 agreement is computed here.
func (s *suite) runsHere(t *testing.T, sh shape) bool {
	t.Helper()
	if !governed(sh) {
		return true
	}
	s.checkAnswer(t, sh, s.firstUse(t, sh))
	return false
}

// elsewhere reports whether the backend computes outside this process.
// SecurityLevelLow is what declares software in this process: Vault, for one,
// denies HardwareBacked and still computes elsewhere.
func (s *suite) elsewhere() bool {
	return s.caps.SecurityLevel != types.SecurityLevelLow
}

// governed reports whether sh is a non-approved shape and this process
// enforces FIPS mode, so that the module refuses the shape here.
func governed(sh shape) bool {
	_, refused := nonApproved[sh.name]
	return refused && fips140.Enforced()
}

// checkAnswer fails the case t of the governed shape sh unless err, what the
// backend answered in this process, is what runsHere requires. It then runs
// the case again outside FIPS mode.
func (s *suite) checkAnswer(t *testing.T, sh shape, err error) {
	t.Helper()
	if !isModuleRefusal(sh.name, err) && (err != nil || !s.elsewhere()) {
		t.Fatalf("%s under GODEBUG=fips140=only: got error %v, want the module's refusal of %s", t.Name(), err, sh.name)
	}
	rerunOutsideFIPS(t, os.Args[0])
}

// firstUse returns the error of the operation that first runs the algorithm of
// the non-approved shape sh: the generation of an X25519 key, and the
// encryption under a symmetric key. The generation of a symmetric key only
// has to draw random bytes, but a backend may set up the cipher in it, so its
// error counts too.
//
// A backend that computes elsewhere may succeed at that, so firstUse goes on
// to what else the backend does by itself: the agreement of two of its X25519
// keys, and the decryption. In a backend that computes here the first success
// is already the fault, and no later refusal may hide it.
func (s *suite) firstUse(t *testing.T, sh shape) error {
	t.Helper()
	if sh.symmetric == "" {
		if s.elsewhere() && s.caps.KeyAgreement {
			_, _, _, err := s.x25519BothWays(t)
			return err
		}
		_, _, _, err := s.tryGenerate(t, sh, "fips", backend.KEY_TYPE_ENCRYPTION)
		return err
	}
	attrs, _, _, err := s.tryGenerate(t, sh, "fips", backend.KEY_TYPE_SECRET)
	if err != nil {
		return err
	}
	enc, err := s.encrypter(t, attrs)
	if err != nil {
		return err
	}
	sealed, err := encrypt(sh.symmetric, enc)
	if err != nil || !s.elsewhere() {
		return err
	}
	return decrypt(sh.symmetric, enc, sealed)
}

// shapes lists every key shape the backend declares and the suite drives:
// the asymmetric ones, the ML-DSA and ML-KEM sets, the symmetric algorithms
// of a backend that claims SymmetricEncryption, then X25519, whether or not
// the backend claims KeyAgreement.
func (s *suite) shapes() []shape {
	shapes := append(s.asymmetricShapes(), s.quantumShapes(s.caps.KeyAlgorithms.MLDSA)...)
	shapes = append(shapes, s.quantumShapes(s.caps.KeyAlgorithms.MLKEM)...)
	shapes = append(shapes, s.symmetricShapes()...)
	if s.caps.KeyAlgorithms.X25519 {
		shapes = append(shapes, s.x25519KeyShape())
	}
	return shapes
}

// quantumShapes returns the shapes of the declared parameter sets algs.
func (s *suite) quantumShapes(algs []types.QuantumAlgorithm) []shape {
	var shapes []shape
	for _, alg := range algs {
		shapes = append(shapes, s.quantumShape(alg))
	}
	return shapes
}

// quantumShape is the ML-DSA or ML-KEM key of the parameter set alg.
func (s *suite) quantumShape(alg types.QuantumAlgorithm) shape {
	return shape{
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
	}
}

// symmetricShapes lists the declared symmetric algorithms, or none when the
// backend denies SymmetricEncryption or cannot generate a symmetric key; the
// SymmetricEncryption section reports either.
func (s *suite) symmetricShapes() []shape {
	if _, ok := s.kp.(types.SymmetricKeyProvider); !ok || !s.caps.SymmetricEncryption {
		return nil
	}
	var shapes []shape
	for _, alg := range s.caps.KeyAlgorithms.Symmetric {
		shapes = append(shapes, s.symmetricShape(alg))
	}
	return shapes
}

// symmetricShape is the symmetric key of algorithm alg.
func (s *suite) symmetricShape(alg types.SymmetricAlgorithm) shape {
	return shape{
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
	}
}

// anyShape returns the shape that drives a section which needs a key of
// whichever kind the backend holds: the cheapest asymmetric shape, else the
// first ML-DSA, ML-KEM, symmetric or X25519 one.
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

// encapsulationKey identifies an ML-KEM key by its encoded public half.
type encapsulationKey struct {
	alg     types.QuantumAlgorithm
	encoded string
}

// Equal reports whether x is the same encapsulation key. One without its
// encoding is the same as no other.
func (k encapsulationKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(encapsulationKey)
	return ok && k.encoded != "" && k == other
}

// Bytes returns the FIPS 203 encoding of the key.
func (k encapsulationKey) Bytes() []byte { return []byte(k.encoded) }

// mlkemPublicKey returns the identity of pub, which must encode a FIPS 203
// encapsulation key of the parameter set alg.
func mlkemPublicKey(alg types.QuantumAlgorithm, pub crypto.PublicKey) (crypto.PublicKey, error) {
	enc, ok := pub.(interface{ Bytes() []byte })
	if !ok {
		return nil, fmt.Errorf("a %T public key does not encode itself", pub)
	}
	if _, _, err := mlkemEncapsulate(alg, pub); err != nil {
		return nil, err
	}
	return encapsulationKey{alg: alg, encoded: string(enc.Bytes())}, nil
}

// secretID identifies a symmetric key by a digest of its bytes, so the
// suite keeps no copy of the key. A key that refuses to show its bytes, as a
// hardware key does, is opaque and equals every other opaque key of its
// algorithm: a section that must tell two such keys apart proves them by use
// (see sameKeyByUse) or reports the case as unproved.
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

// fetch returns the key the backend holds under attrs, and an error of the
// backend's as it is.
func (s *suite) fetch(ctx context.Context, sh shape, attrs *types.KeyAttributes) (any, error) {
	if sh.symmetric == "" {
		return s.kp.GetKey(ctx, attrs)
	}
	skp, ok := s.kp.(types.SymmetricKeyProvider)
	if !ok {
		return nil, fmt.Errorf("%T does not implement types.SymmetricKeyProvider", s.kp)
	}
	return skp.GetSymmetricKey(ctx, attrs)
}

// read returns the identity of the key the backend holds under attrs. An
// error of the backend's is returned as it is.
func (s *suite) read(ctx context.Context, sh shape, attrs *types.KeyAttributes) (crypto.PublicKey, error) {
	key, err := s.fetch(ctx, sh, attrs)
	if err != nil {
		return nil, err
	}
	return sh.identity(key)
}

// use proves the key named attrs, whose identity is want, does the work its
// shape is for: a symmetric key encrypts and decrypts, an ML-KEM key of a
// backend that claims KeyEncapsulation decapsulates, an X25519 key of one
// that claims KeyAgreement derives its peer's secret, and a signing key of a
// backend that claims signing signs, an ML-DSA one as its options say. Other
// keys pass unused.
func (s *suite) use(t *testing.T, sh shape, attrs *types.KeyAttributes, want crypto.PublicKey) error {
	t.Helper()
	switch {
	case sh.symmetric != "":
		return s.roundTrip(t, attrs)
	case sh.quantum.IsKEM():
		if !s.caps.KeyEncapsulation {
			return nil
		}
		return s.decapsulate(t, sh, attrs, want)
	case attrs.X25519Attributes != nil:
		if !s.caps.KeyAgreement {
			return nil
		}
		return s.agree(t, sh, attrs, want)
	case sh.quantum == "" && !s.caps.Signing:
		return nil
	case sh.quantum.IsSignature() && !s.caps.QuantumSigning && !s.caps.Signing:
		return nil
	}
	signer, err := s.kp.Signer(s.ctx(t), attrs)
	if err != nil {
		return fmt.Errorf("get the %s signer: %w", sh.name, err)
	}
	if err := signAndVerify(sh, signer, want); err != nil {
		return err
	}
	if pub, ok := want.(*mldsa.PublicKey); ok {
		checkMLDSAOptions(t, sh.quantum, signer, pub)
	}
	return nil
}

// decapsulate proves the ML-KEM key the backend holds under attrs recovers
// the shared secrets encapsulated to want.
func (s *suite) decapsulate(t *testing.T, sh shape, attrs *types.KeyAttributes, want crypto.PublicKey) error {
	t.Helper()
	key, err := s.fetch(s.ctx(t), sh, attrs)
	if err != nil {
		return fmt.Errorf("get the %s key: %w", sh.name, err)
	}
	dec, ok := key.(Decapsulator)
	if !ok {
		return fmt.Errorf("the %s key of type %T cannot decapsulate", sh.name, key)
	}
	return checkDecapsulation(sh.quantum, want, dec)
}

// encrypter returns the backend's encrypter for the symmetric key named
// attrs.
func (s *suite) encrypter(t *testing.T, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	t.Helper()
	skp, ok := s.kp.(types.SymmetricKeyProvider)
	if !ok {
		return nil, fmt.Errorf("%T does not implement types.SymmetricKeyProvider", s.kp)
	}
	enc, err := skp.SymmetricEncrypter(s.ctx(t), attrs)
	if err != nil {
		return nil, fmt.Errorf("get the %s encrypter: %w", attrs.SymmetricAlgorithm, err)
	}
	if enc == nil {
		return nil, fmt.Errorf("the backend returned a nil %s encrypter and no error", attrs.SymmetricAlgorithm)
	}
	return enc, nil
}

// symmetricMessage and symmetricAAD are what the suite encrypts under a
// symmetric key.
const (
	symmetricMessage = "go-xkms backend conformance"
	symmetricAAD     = "conformance-aad"
)

// encrypt encrypts symmetricMessage with enc, of a key of algorithm alg.
func encrypt(alg types.SymmetricAlgorithm, enc types.SymmetricEncrypter) (*types.EncryptedData, error) {
	sealed, err := enc.Encrypt([]byte(symmetricMessage), &types.EncryptOptions{AdditionalData: []byte(symmetricAAD)})
	if err != nil {
		return nil, fmt.Errorf("encrypt with %s: %w", alg, err)
	}
	if sealed == nil || len(sealed.Ciphertext) == 0 {
		return nil, fmt.Errorf("encrypting with %s returned no ciphertext and no error", alg)
	}
	return sealed, nil
}

// cloneEncrypted returns a copy of sealed that shares no byte with it.
func cloneEncrypted(sealed *types.EncryptedData) *types.EncryptedData {
	c := *sealed
	c.Ciphertext = bytes.Clone(sealed.Ciphertext)
	c.Nonce = bytes.Clone(sealed.Nonce)
	c.Tag = bytes.Clone(sealed.Tag)
	c.IV = bytes.Clone(sealed.IV)
	c.Metadata = cloneMetadata(sealed.Metadata)
	return &c
}

// decrypt decrypts with enc what encrypt returned, and checks the message. The
// backend gets a copy, because the callers use sealed again.
func decrypt(alg types.SymmetricAlgorithm, enc types.SymmetricEncrypter, sealed *types.EncryptedData) error {
	got, err := enc.Decrypt(cloneEncrypted(sealed), &types.DecryptOptions{AdditionalData: []byte(symmetricAAD)})
	if err != nil {
		return fmt.Errorf("decrypt with %s: %w", alg, err)
	}
	if string(got) != symmetricMessage {
		return fmt.Errorf("decrypting with %s returned %q, want %q", alg, got, symmetricMessage)
	}
	return nil
}

// roundTrip encrypts and decrypts a message under the symmetric key named
// attrs, and checks that a tampered ciphertext is refused.
func (s *suite) roundTrip(t *testing.T, attrs *types.KeyAttributes) error {
	t.Helper()
	alg := attrs.SymmetricAlgorithm
	enc, err := s.encrypter(t, attrs)
	if err != nil {
		return err
	}
	sealed, err := encrypt(alg, enc)
	if err != nil {
		return err
	}
	if err := decrypt(alg, enc, sealed); err != nil {
		return err
	}
	tampered := cloneEncrypted(sealed)
	tampered.Ciphertext[0] ^= 0x01
	if _, err := enc.Decrypt(tampered, &types.DecryptOptions{AdditionalData: []byte(symmetricAAD)}); err == nil {
		return fmt.Errorf("decrypting with %s accepted a tampered ciphertext", alg)
	}
	return nil
}

// sameKeyByUse proves that the opaque symmetric key now held under attrs is
// the one generated encrypts with: each decrypts what the other encrypted,
// and a second key of the shape refuses both. A types.SymmetricKey has
// no operation of its own, so the encrypters stand for the keys.
func (s *suite) sameKeyByUse(t *testing.T, sh shape, attrs *types.KeyAttributes, generated types.SymmetricEncrypter) error {
	t.Helper()
	alg := sh.symmetric
	held, err := s.encrypter(t, attrs)
	if err != nil {
		return err
	}
	otherAttrs, _ := s.generate(t, sh, "keys-other", backend.KEY_TYPE_SECRET)
	other, err := s.encrypter(t, otherAttrs)
	if err != nil {
		return err
	}
	for _, pair := range []struct{ from, to types.SymmetricEncrypter }{{generated, held}, {held, generated}} {
		sealed, err := encrypt(alg, pair.from)
		if err != nil {
			return err
		}
		if err := decrypt(alg, pair.to, sealed); err != nil {
			return fmt.Errorf("the key held is not the key generated: %w", err)
		}
		// Every types.SymmetricAlgorithm authenticates its ciphertext, so a
		// wrong key is an error: another plaintext and no error is not a
		// refusal.
		if _, err := other.Decrypt(sealed, &types.DecryptOptions{AdditionalData: []byte(symmetricAAD)}); err == nil {
			return fmt.Errorf("another %s key decrypts what the generated key encrypted, or returns some plaintext and no error", alg)
		}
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
