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

package conformance_test

import (
	"context"
	"crypto"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/conformance"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/symmetric"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// shapeLies maps each way a backend without an asymmetric key misbehaves to
// the failures the suite must report. The symmetric- modes drive
// symmetricLiar and the quantum- modes quantumLiar.
var shapeLies = map[string][]string{
	"symmetric-delete-noop":          {"GetSymmetricKey aes128-gcm after DeleteKey: got <nil>"},
	"symmetric-get-other-key":        {"GetSymmetricKey aes128-gcm returned a different key from GenerateSymmetricKey"},
	"symmetric-wrong-size":           {"the key is aes128-gcm of 128 bits, want aes256-gcm of 256"},
	"symmetric-undeclared":           {"Capabilities() declares no key shape the suite can generate"},
	"symmetric-claims-signing":       {"Signing is claimed but KeyAlgorithms declares no key shape that signs"},
	"symmetric-rotation-noop":        {"RotateKey aes128-gcm left the key unchanged"},
	"symmetric-opaque":               {"nothing shows the rotation changed it", "nothing shows it is the imported one", "nothing shows the export holds it"},
	"symmetric-import-other":         {"ImportKey accepted tampered wrapped key material", "GetSymmetricKey after ImportKey returned a key other than the imported one"},
	"symmetric-export-other":         {"ExportKeyTo aes128-gcm released a key other than the requested one"},
	"symmetric-accepts-tamper":       {"decrypting with aes128-gcm accepted a tampered ciphertext"},
	"symmetric-rotation-breaks":      {"aes128-gcm after RotateKey: get the aes128-gcm encrypter: rotated away"},
	"symmetric-claims-hardware":      {"HardwareBacked is claimed but GenerateSymmetricKey aes128-gcm released the private key"},
	"symmetric-opaque-replaced":      {"aes128-gcm after GetSymmetricKey: the key held is not the key generated: decrypt with aes128-gcm"},
	"symmetric-opaque-shared":        {"aes128-gcm after GetSymmetricKey: another aes128-gcm key decrypts what the generated key encrypted"},
	"symmetric-opaque-garbage":       {"aes128-gcm after GetSymmetricKey: another aes128-gcm key decrypts what the generated key encrypted, or returns some plaintext and no error"},
	"symmetric-spoils-ciphertext":    {"decrypting with aes128-gcm accepted a tampered ciphertext"},
	"symmetric-opaque-shared-spoils": {"aes128-gcm after GetSymmetricKey: another aes128-gcm key decrypts what the generated key encrypted"},
	"quantum-spoils-ciphertext":      {"decapsulating with the ML-KEM-768 key recovered the shared secret from a tampered ciphertext"},
	"quantum-rotation-noop":          {"RotateKey ML-DSA-44 left the key unchanged"},
	"quantum-signer-other-key":       {"the signer reports a public key other than the requested key's"},
	"quantum-get-other-kem":          {"GetKey ML-KEM-768 returned a different key from GenerateKey"},
	"quantum-rotation-old-kem":       {"ML-KEM-768 after RotateKey: decapsulating with the ML-KEM-768 key recovered a different shared secret"},
	"quantum-claims-import":          {"does not implement backend.ImportBackend"},
}

// newShapeLiar returns the backend mode names and the store type its keys
// are stored under.
func newShapeLiar(t *testing.T, mode string) (types.KeyProvider, types.StoreType) {
	t.Helper()
	if _, ok := shapeLies[mode]; !ok {
		t.Fatalf("no such mode %q", mode)
	}
	if strings.HasPrefix(mode, "quantum-") {
		qb, err := quantum.New(storage.New())
		if err != nil {
			t.Fatalf("quantum.New: %v", err)
		}
		return &quantumLiar{QuantumBackend: qb, mode: mode}, types.StoreQuantum
	}
	kp, err := symmetric.NewBackend(&symmetric.Config{KeyStorage: storage.New()})
	if err != nil {
		t.Fatalf("symmetric.NewBackend: %v", err)
	}
	sb, ok := kp.(*symmetric.Backend)
	if !ok {
		t.Fatalf("symmetric.NewBackend returned a %T", kp)
	}
	return &symmetricLiar{
		Backend: sb,
		mode:    mode,
		shared:  map[types.SymmetricAlgorithm]*types.KeyAttributes{},
	}, types.StoreSoftware
}

// symmetricLiar is the symmetric backend with one behaviour altered as mode
// names.
type symmetricLiar struct {
	*symmetric.Backend
	mode    string
	rotated bool

	// shared is the first key named per algorithm, which the
	// symmetric-opaque-shared modes encrypt with whatever key is asked for.
	shared map[types.SymmetricAlgorithm]*types.KeyAttributes
}

// opaque reports whether the backend's keys refuse to show their bytes.
func (l *symmetricLiar) opaque() bool { return strings.HasPrefix(l.mode, "symmetric-opaque") }

func (l *symmetricLiar) Capabilities() types.Capabilities {
	caps := l.Backend.Capabilities()
	switch l.mode {
	case "symmetric-undeclared":
		caps.KeyAlgorithms.Symmetric = nil
	case "symmetric-claims-signing":
		caps.Signing = true
	case "symmetric-claims-hardware":
		caps.HardwareBacked, caps.SecurityLevel = true, types.SecurityLevelHigh
	}
	return caps
}

func (l *symmetricLiar) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if l.mode == "symmetric-delete-noop" {
		return nil
	}
	return l.Backend.DeleteKey(ctx, attrs)
}

// opaqueKey is a symmetric key that refuses to show its bytes.
type opaqueKey struct{ types.SymmetricKey }

func (opaqueKey) Raw() ([]byte, error) { return nil, backend.ErrNotSupported }

func (l *symmetricLiar) GenerateSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	key, err := l.Backend.GenerateSymmetricKey(ctx, attrs)
	if err != nil {
		return nil, err
	}
	switch {
	case l.opaque():
		return opaqueKey{key}, nil
	case l.mode == "symmetric-wrong-size" && attrs.SymmetricAlgorithm == types.SymmetricAES256GCM:
		return symmetric.NewAESKey(string(types.SymmetricAES128GCM), make([]byte, 16))
	}
	return key, nil
}

func (l *symmetricLiar) GetSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	key, err := l.Backend.GetSymmetricKey(ctx, attrs)
	if err != nil {
		return nil, err
	}
	switch {
	case l.opaque():
		if l.mode == "symmetric-opaque-replaced" {
			if err := l.Backend.RotateKey(ctx, attrs); err != nil {
				return nil, err
			}
		}
		return opaqueKey{key}, nil
	case l.mode == "symmetric-get-other-key" && attrs.SymmetricAlgorithm == types.SymmetricAES128GCM:
		return symmetric.NewAESKey(string(attrs.SymmetricAlgorithm), make([]byte, 16))
	}
	return key, nil
}

func (l *symmetricLiar) SymmetricEncrypter(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	if l.rotated {
		return nil, errors.New("rotated away")
	}
	if strings.HasPrefix(l.mode, "symmetric-opaque-shared") {
		if l.shared[attrs.SymmetricAlgorithm] == nil {
			l.shared[attrs.SymmetricAlgorithm] = attrs
		}
		attrs = l.shared[attrs.SymmetricAlgorithm]
	}
	enc, err := l.Backend.SymmetricEncrypter(ctx, attrs)
	switch {
	case err != nil:
		return nil, err
	case l.mode == "symmetric-accepts-tamper":
		return &forgivingEncrypter{SymmetricEncrypter: enc}, nil
	case l.mode == "symmetric-spoils-ciphertext", l.mode == "symmetric-opaque-shared-spoils":
		return &spoilingEncrypter{SymmetricEncrypter: enc}, nil
	case l.mode == "symmetric-opaque-garbage" && strings.HasPrefix(attrs.CN, "conformance-keys-other-"):
		return garbageEncrypter{enc}, nil
	}
	return enc, nil
}

// garbageEncrypter returns some plaintext and no error for a ciphertext its
// key does not decrypt.
type garbageEncrypter struct{ types.SymmetricEncrypter }

func (g garbageEncrypter) Decrypt(sealed *types.EncryptedData, opts *types.DecryptOptions) ([]byte, error) {
	if plaintext, err := g.SymmetricEncrypter.Decrypt(sealed, opts); err == nil {
		return plaintext, nil
	}
	return []byte("garbage"), nil
}

// spoilingEncrypter clears each ciphertext it decrypted, and accepts it again
// with the first byte altered.
type spoilingEncrypter struct {
	types.SymmetricEncrypter

	// seen and plaintext are the last ciphertext decrypted, but for its first
	// byte, and what it held.
	seen      string
	plaintext []byte
}

func (e *spoilingEncrypter) Decrypt(sealed *types.EncryptedData, opts *types.DecryptOptions) ([]byte, error) {
	rest := string(sealed.Ciphertext[1:])
	if e.plaintext != nil && rest == e.seen {
		return e.plaintext, nil
	}
	plaintext, err := e.SymmetricEncrypter.Decrypt(sealed, opts)
	if err != nil {
		return nil, err
	}
	clear(sealed.Ciphertext)
	e.seen, e.plaintext = rest, plaintext
	return plaintext, nil
}

// spoilingKEM does the same for the ciphertexts it decapsulates.
type spoilingKEM struct {
	mixedKEM
	seen   string
	secret []byte
}

func (k *spoilingKEM) Decapsulate(ciphertext []byte) ([]byte, error) {
	rest := string(ciphertext[1:])
	if k.secret != nil && rest == k.seen {
		return k.secret, nil
	}
	secret, err := k.mixedKEM.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	clear(ciphertext)
	k.seen, k.secret = rest, secret
	return secret, nil
}

// forgivingEncrypter returns the last plaintext for whatever it is asked to
// decrypt.
type forgivingEncrypter struct {
	types.SymmetricEncrypter
	last []byte
}

func (f *forgivingEncrypter) Encrypt(plaintext []byte, opts *types.EncryptOptions) (*types.EncryptedData, error) {
	f.last = plaintext
	return f.SymmetricEncrypter.Encrypt(plaintext, opts)
}

func (f *forgivingEncrypter) Decrypt(*types.EncryptedData, *types.DecryptOptions) ([]byte, error) {
	return f.last, nil
}

func (l *symmetricLiar) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	switch l.mode {
	case "symmetric-rotation-noop":
		return nil
	case "symmetric-rotation-breaks":
		l.rotated = true
	}
	return l.Backend.RotateKey(ctx, attrs)
}

func (l *symmetricLiar) ImportKey(ctx context.Context, attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
	if l.mode == "symmetric-import-other" {
		_, err := l.Backend.GenerateSymmetricKey(ctx, attrs)
		return err
	}
	return l.Backend.ImportKey(ctx, attrs, wrapped)
}

func (l *symmetricLiar) ExportKeyTo(ctx context.Context, attrs *types.KeyAttributes, dst *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	if l.mode == "symmetric-export-other" {
		other := *attrs
		other.CN += "-other"
		if _, err := l.Backend.GenerateSymmetricKey(ctx, &other); err != nil {
			return nil, err
		}
		attrs = &other
	}
	return l.Backend.ExportKeyTo(ctx, attrs, dst)
}

// quantumLiar is the quantum backend with one behaviour altered as mode
// names.
type quantumLiar struct {
	*quantum.QuantumBackend
	mode string

	// replaced is the ML-KEM key the last rotation replaced.
	replaced crypto.PrivateKey
}

// mixedKEM decapsulates with one key and reports another's public half.
type mixedKEM struct {
	conformance.Decapsulator
	public crypto.PublicKey
}

func (m mixedKEM) Public() crypto.PublicKey { return m.public }

func (l *quantumLiar) Capabilities() types.Capabilities {
	caps := l.QuantumBackend.Capabilities()
	if l.mode == "quantum-claims-import" {
		caps.Import = true
	}
	return caps
}

func (l *quantumLiar) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := l.QuantumBackend.GenerateKey(ctx, attrs)
	if err != nil || l.mode != "quantum-spoils-ciphertext" || !attrs.QuantumAttributes.Algorithm.IsKEM() {
		return key, err
	}
	dec, decapsulates := key.(conformance.Decapsulator)
	half, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok || !decapsulates {
		return nil, errors.New("the generated key is not an ML-KEM key")
	}
	return &spoilingKEM{mixedKEM: mixedKEM{Decapsulator: dec, public: half.Public()}}, nil
}

func (l *quantumLiar) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if l.mode == "quantum-rotation-noop" {
		return nil
	}
	if l.mode == "quantum-rotation-old-kem" && attrs.QuantumAttributes.Algorithm.IsKEM() {
		key, err := l.QuantumBackend.GetKey(ctx, attrs)
		if err != nil {
			return err
		}
		l.replaced = key
	}
	return l.QuantumBackend.RotateKey(ctx, attrs)
}

// otherKey generates another key of the shape attrs names.
func (l *quantumLiar) otherKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	other := *attrs
	other.CN += "-other"
	return l.GenerateKey(ctx, &other)
}

func (l *quantumLiar) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := l.QuantumBackend.GetKey(ctx, attrs)
	if err == nil && l.mode == "quantum-get-other-kem" && attrs.QuantumAttributes.Algorithm.IsKEM() {
		return l.otherKey(ctx, attrs)
	}
	if err == nil && l.replaced != nil && attrs.QuantumAttributes.Algorithm.IsKEM() {
		old, decapsulates := l.replaced.(conformance.Decapsulator)
		current, ok := key.(interface{ Public() crypto.PublicKey })
		if !ok || !decapsulates {
			return nil, errors.New("the rotated key is not an ML-KEM key")
		}
		return mixedKEM{Decapsulator: old, public: current.Public()}, nil
	}
	return key, err
}

func (l *quantumLiar) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if l.mode != "quantum-signer-other-key" {
		return l.QuantumBackend.Signer(ctx, attrs)
	}
	key, err := l.otherKey(ctx, attrs)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("the other key does not sign")
	}
	return signer, nil
}

// runShapeLiar runs the suite against the backend mode names.
func runShapeLiar(t *testing.T, mode string) {
	t.Helper()
	kp, storeType := newShapeLiar(t, mode)
	conformance.Run(t, conformance.Target{
		StoreType: storeType,
		New:       func(*testing.T) types.KeyProvider { return kp },
	})
}

// opaqueBackend is the symmetric backend of a device that never shows a key
// and neither rotates nor exchanges nor seals under one.
type opaqueBackend struct{ types.SymmetricKeyProvider }

func (b opaqueBackend) Capabilities() types.Capabilities {
	caps := withoutExchange(b.SymmetricKeyProvider.Capabilities())
	caps.KeyRotation, caps.Sealing = false, false
	caps.HardwareBacked, caps.SecurityLevel = true, types.SecurityLevelHigh
	return caps
}

func (opaqueBackend) RotateKey(context.Context, *types.KeyAttributes) error {
	return backend.ErrOperationNotSupported
}

// TestConformance_OpaqueSymmetricKeys passes a backend whose symmetric keys
// do not show their bytes: the suite tells them apart by use.
func TestConformance_OpaqueSymmetricKeys(t *testing.T) {
	kp, storeType := newShapeLiar(t, "symmetric-opaque")
	skp, ok := kp.(types.SymmetricKeyProvider)
	if !ok {
		t.Fatalf("%T generates no symmetric key", kp)
	}
	conformance.Run(t, conformance.Target{
		StoreType: storeType,
		New:       func(*testing.T) types.KeyProvider { return opaqueBackend{skp} },
	})
}
