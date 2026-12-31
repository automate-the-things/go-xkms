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
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/conformance"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/x25519"
	"github.com/jeremyhahn/go-xkms/pkg/quantum/mlkem512"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testing/fipstest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// newSoftware returns a software backend over memory storage.
func newSoftware(t *testing.T) types.SymmetricKeyProvider {
	t.Helper()
	kp, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	if err != nil {
		t.Fatalf("software.NewBackend: %v", err)
	}
	return kp
}

// TestConformance_Software runs the suite against the software backend.
func TestConformance_Software(t *testing.T) {
	conformance.Run(t, conformance.Target{
		New: func(t *testing.T) types.KeyProvider { return newSoftware(t) },
	})
}

// lyingBackend wraps the software backend with a Capabilities answer and
// method overrides that break the contract, one way per mode.
type lyingBackend struct {
	types.SymmetricKeyProvider
	mode string
}

// withoutExchange denies the capabilities whose methods a wrapper embedding
// types.SymmetricKeyProvider neither promotes nor forwards.
func withoutExchange(caps types.Capabilities) types.Capabilities {
	caps.Import, caps.Export = false, false
	return caps
}

func (l *lyingBackend) Capabilities() types.Capabilities {
	caps := withoutExchange(l.SymmetricKeyProvider.Capabilities())
	switch l.mode {
	case "signing-denied-but-works":
		caps.Signing = false
	case "rotation-denied-but-works":
		caps.KeyRotation = false
	case "symmetric-claimed-undeclared":
		caps.KeyAlgorithms.Symmetric = nil
	case "keys-false":
		caps.Keys = false
	case "quantum-signing-denied-but-works":
		caps.QuantumSigning = false
		caps.KeyAlgorithms.MLDSA = nil
	case "kem-denied-but-declared":
		caps.KeyEncapsulation = false
		caps.KeyAlgorithms.MLKEM = []types.QuantumAlgorithm{types.QuantumAlgorithmMLKEM768}
	case "kem-claimed-undrivable":
		caps.KeyAlgorithms.MLKEM = []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA65}
	case "sealing-denied-but-works":
		caps.Sealing = false
	case "mldsa-wrong-set":
		caps.KeyAlgorithms.MLDSA = []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA44}
	case "mldsa-undeclared-but-works":
		caps.KeyAlgorithms.MLDSA = []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA65}
	case "mlkem-undeclared-but-works":
		caps.KeyAlgorithms.MLKEM = []types.QuantumAlgorithm{types.QuantumAlgorithmMLKEM768}
	case "ecdsa-undeclared-but-works":
		caps.KeyAlgorithms.ECDSACurves = []string{"P-256", "P-384"}
	case "quantum-signing-claimed-no-set":
		caps.KeyAlgorithms.MLDSA = nil
	case "kem-claimed-no-set":
		caps.KeyAlgorithms.MLKEM = nil
	case "symmetric-denied-but-declared":
		caps.SymmetricEncryption = false
	case "fips-chacha-accepted-by-device", "fips-chacha-plaintext-on-device", "fips-chacha-decrypt-fails-on-device",
		"fips-x25519-accepted-by-device", "fips-x25519-zero-on-device", "fips-x25519-empty-on-device",
		"fips-x25519-short-on-device", "fips-x25519-derive-fails-on-device":
		caps.SecurityLevel = types.SecurityLevelHigh
	}
	return caps
}

// remap swaps a requested ML-DSA-44 key for an ML-DSA-65 one in the
// mldsa-wrong-set mode.
func (l *lyingBackend) remap(attrs *types.KeyAttributes) *types.KeyAttributes {
	if l.mode != "mldsa-wrong-set" || attrs == nil || attrs.QuantumAttributes == nil ||
		attrs.QuantumAttributes.Algorithm != types.QuantumAlgorithmMLDSA44 {
		return attrs
	}
	c := *attrs
	c.QuantumAttributes = &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65}
	return &c
}

func (l *lyingBackend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if l.mode == "mlkem512-undeclared-but-works" && attrs.QuantumAttributes != nil &&
		attrs.QuantumAttributes.Algorithm == types.QuantumAlgorithmMLKEM512 {
		return newMLKEM512Key()
	}
	if attrs.X25519Attributes != nil && fips140.Enforced() {
		switch l.mode {
		case "fips-x25519-other-error":
			return nil, errors.New("some other failure")
		case "fips-x25519-other-refusal":
			return nil, gcmRefusal()
		case "fips-x25519-accepted", "fips-x25519-zero-on-device", "fips-x25519-empty-on-device",
			"fips-x25519-short-on-device", "fips-x25519-derive-fails-on-device":
			return remoteX25519{}, nil
		case "fips-x25519-accepted-by-device":
			var key crypto.PrivateKey
			var err error
			fips140.WithoutEnforcement(func() { key, err = l.SymmetricKeyProvider.GenerateKey(ctx, attrs) })
			return key, err
		}
	}
	key, err := l.SymmetricKeyProvider.GenerateKey(ctx, l.remap(attrs))
	if l.mode == "generate-nil-key" && err == nil {
		return nil, nil
	}
	return key, err
}

// remoteX25519 stands for an X25519 key another machine made. Its public half
// is empty: under GODEBUG=fips140=only this process cannot make one.
type remoteX25519 struct{}

func (remoteX25519) Public() crypto.PublicKey { return &x25519.PublicKeyStorage{} }

// gcmRefusal returns, wrapped, what the module answers under
// GODEBUG=fips140=only to GCM under a caller's nonce.
func gcmRefusal() error {
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		return err
	}
	_, err = cipher.NewGCM(block)
	return fmt.Errorf("wrap the key: %w", err)
}

// GenerateSymmetricKey refuses, in the symmetric-denied-but-declared mode,
// with the error a denied capability calls for: only the declaration is wrong.
// In the at-creation modes under GODEBUG=fips140=only it sets up the cipher of
// a ChaCha20-Poly1305 key at once, and fails.
func (l *lyingBackend) GenerateSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	if l.mode == "symmetric-denied-but-declared" {
		return nil, backend.ErrOperationNotSupported
	}
	if fips140.Enforced() && strings.Contains(string(attrs.SymmetricAlgorithm), "chacha20") {
		switch l.mode {
		case "fips-chacha-refused-at-creation":
			_, err := chacha20poly1305.New(make([]byte, chacha20poly1305.KeySize))
			return nil, fmt.Errorf("set up the cipher: %w", err)
		case "fips-chacha-other-error-at-creation":
			return nil, errors.New("some other failure")
		case "fips-chacha-other-refusal-at-creation":
			return nil, gcmRefusal()
		}
	}
	return l.SymmetricKeyProvider.GenerateSymmetricKey(ctx, attrs)
}

// SymmetricEncrypter answers, in the fips-chacha modes under
// GODEBUG=fips140=only, for a ChaCha20-Poly1305 key with an encrypter that
// does not meet the module's refusal. In the symmetric-shows-plaintext mode it
// answers for every key with one that encrypts nothing.
func (l *lyingBackend) SymmetricEncrypter(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	enc, err := l.SymmetricKeyProvider.SymmetricEncrypter(ctx, attrs)
	if err == nil && l.mode == "symmetric-shows-plaintext" {
		return showsPlaintext{SymmetricEncrypter: enc}, nil
	}
	if err != nil || !fips140.Enforced() || !strings.Contains(string(attrs.SymmetricAlgorithm), "chacha20") {
		return enc, err
	}
	switch l.mode {
	case "fips-chacha-other-refusal":
		return unrefused{SymmetricEncrypter: enc, err: gcmRefusal()}, nil
	case "fips-chacha-other-error":
		return unrefused{SymmetricEncrypter: enc, err: errors.New("some other failure")}, nil
	case "fips-chacha-accepted":
		_, err := chacha20poly1305.New(make([]byte, chacha20poly1305.KeySize))
		return unrefused{SymmetricEncrypter: enc, decryptErr: err}, nil
	case "fips-chacha-accepted-by-device":
		return unrefused{SymmetricEncrypter: enc}, nil
	case "fips-chacha-plaintext-on-device":
		return showsPlaintext{SymmetricEncrypter: enc}, nil
	case "fips-chacha-decrypt-fails-on-device":
		return unrefused{SymmetricEncrypter: enc, decryptErr: errors.New("some other failure")}, nil
	}
	return enc, nil
}

// unrefused encrypts and decrypts with the software backend's key outside the
// mode, as a device does. Encrypt fails with err and Decrypt with decryptErr
// when it is set.
type unrefused struct {
	types.SymmetricEncrypter
	err, decryptErr error
}

func (u unrefused) Encrypt(message []byte, opts *types.EncryptOptions) (sealed *types.EncryptedData, err error) {
	if u.err != nil {
		return nil, u.err
	}
	fips140.WithoutEnforcement(func() { sealed, err = u.SymmetricEncrypter.Encrypt(message, opts) })
	return sealed, err
}

func (u unrefused) Decrypt(sealed *types.EncryptedData, opts *types.DecryptOptions) (message []byte, err error) {
	if u.decryptErr != nil {
		return nil, u.decryptErr
	}
	fips140.WithoutEnforcement(func() { message, err = u.SymmetricEncrypter.Decrypt(sealed, opts) })
	return message, err
}

// showsPlaintext returns the message behind its digest as the ciphertext. It
// refuses a tampered ciphertext, so only the message in it gives it away.
type showsPlaintext struct{ types.SymmetricEncrypter }

func (showsPlaintext) Encrypt(message []byte, _ *types.EncryptOptions) (*types.EncryptedData, error) {
	sum := sha256.Sum256(message)
	return &types.EncryptedData{Ciphertext: append(sum[:], message...)}, nil
}

func (showsPlaintext) Decrypt(sealed *types.EncryptedData, _ *types.DecryptOptions) ([]byte, error) {
	if len(sealed.Ciphertext) < sha256.Size {
		return nil, errors.New("the ciphertext is too short")
	}
	message := sealed.Ciphertext[sha256.Size:]
	if sum := sha256.Sum256(message); !bytes.Equal(sum[:], sealed.Ciphertext[:sha256.Size]) {
		return nil, errors.New("the ciphertext was tampered with")
	}
	return message, nil
}

func (l *lyingBackend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	err := l.SymmetricKeyProvider.DeleteKey(ctx, l.remap(attrs))
	if l.mode == "generate-nil-key" && err == nil {
		fmt.Fprintf(os.Stderr, "lying backend: deleted %s\n", attrs.CN)
	}
	return err
}

func (l *lyingBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	switch l.mode {
	case "signing-denied-other-error":
		return nil, errors.New("some other failure")
	case "signer-wrong-key", "signer-wrong-key-honest-public":
		own, err := l.SymmetricKeyProvider.Signer(ctx, attrs)
		if err != nil {
			return nil, err
		}
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		if l.mode == "signer-wrong-key" {
			return other, nil
		}
		return &reportsOther{Signer: other, public: own.Public()}, nil
	}
	signer, err := l.SymmetricKeyProvider.Signer(ctx, l.remap(attrs))
	if err != nil || (l.mode != "mldsa-context-dropped" && l.mode != "mldsa-hash-accepted") {
		return signer, err
	}
	return &dropsOptions{Signer: signer, mode: l.mode}, nil
}

// dropsOptions signs with the backend's key but drops what the options of an
// ML-DSA signature say: the context, or that the input is a digest.
type dropsOptions struct {
	crypto.Signer
	mode string
}

func (d *dropsOptions) Sign(r io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, ok := d.Public().(interface {
		MLDSA() (*mldsa.PublicKey, error)
	}); !ok {
		return d.Signer.Sign(r, message, opts)
	}
	_, hasContext := opts.(*mldsa.Options)
	if hasContext == (d.mode == "mldsa-context-dropped") {
		return d.Signer.Sign(r, message, nil)
	}
	return d.Signer.Sign(r, message, opts)
}

// reportsOther signs with one key and reports another's public key.
type reportsOther struct {
	crypto.Signer
	public crypto.PublicKey
}

func (r *reportsOther) Public() crypto.PublicKey { return r.public }

func (l *lyingBackend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	if l.mode == "decrypter-wrong-key" {
		return rsa.GenerateKey(rand.Reader, 2048)
	}
	return l.SymmetricKeyProvider.Decrypter(ctx, attrs)
}

func (l *lyingBackend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	switch l.mode {
	case "rotation-claimed-fails":
		return errors.New("rotation broke")
	case "rotation-noop":
		return nil
	}
	return l.SymmetricKeyProvider.RotateKey(ctx, attrs)
}

func (l *lyingBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if l.mode == "missing-key-wrong-error" {
		key, err := l.SymmetricKeyProvider.GetKey(ctx, attrs)
		if errors.Is(err, backend.ErrKeyNotFound) {
			return nil, errors.New("unreachable")
		}
		return key, err
	}
	return l.SymmetricKeyProvider.GetKey(ctx, l.remap(attrs))
}

// DeriveSharedSecret is the software backend's, or in the x25519-constant
// mode a fixed secret that agrees with itself in both directions. In the
// fips-x25519 modes under GODEBUG=fips140=only it is what a device answers: the
// real secret, one that is none, or an error.
func (l *lyingBackend) DeriveSharedSecret(ctx context.Context, attrs *types.KeyAttributes, pub crypto.PublicKey) ([]byte, error) {
	if l.mode == "x25519-constant" {
		return bytes.Repeat([]byte{1}, 32), nil
	}
	if attrs.X25519Attributes != nil && fips140.Enforced() {
		switch l.mode {
		case "fips-x25519-accepted":
			_, err := ecdh.X25519().GenerateKey(rand.Reader)
			return nil, err
		case "fips-x25519-accepted-by-device":
			var secret []byte
			var err error
			fips140.WithoutEnforcement(func() {
				secret, err = l.SymmetricKeyProvider.(types.KeyAgreement).DeriveSharedSecret(ctx, attrs, pub)
			})
			return secret, err
		case "fips-x25519-zero-on-device":
			return make([]byte, 32), nil
		case "fips-x25519-empty-on-device":
			return nil, nil
		case "fips-x25519-short-on-device":
			return bytes.Repeat([]byte{1}, 31), nil
		case "fips-x25519-derive-fails-on-device":
			return nil, errors.New("some other failure")
		}
	}
	return l.SymmetricKeyProvider.(types.KeyAgreement).DeriveSharedSecret(ctx, attrs, pub)
}

// mlkem512Key is a working ML-KEM-512 key, a set the software backend
// refuses.
type mlkem512Key struct {
	*mlkem512.MLKEM512
	pub mlkem512Public
}

type mlkem512Public []byte

func (p mlkem512Public) Bytes() []byte { return p }

func (k *mlkem512Key) Public() crypto.PublicKey { return k.pub }

// mlkem512Works reports whether ML-KEM-512 works in this process. Under
// GODEBUG=fips140=only it does not, so no backend can lie about it there:
// mlkem512Works requires the refusal, then runs t again outside that mode.
func mlkem512Works(t *testing.T) bool {
	t.Helper()
	if _, err := newMLKEM512Key(); fips140.Enforced() && !errors.Is(err, mlkem512.ErrFIPSMode) {
		t.Fatalf("ML-KEM-512 under GODEBUG=fips140=only: got %v, want mlkem512.ErrFIPSMode", err)
	}
	return fipstest.OutsideFIPS(t)
}

func newMLKEM512Key() (crypto.PrivateKey, error) {
	kem, err := mlkem512.New()
	if err != nil {
		return nil, err
	}
	pub, err := kem.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	return &mlkem512Key{MLKEM512: kem, pub: pub}, nil
}

// noExchange is the software backend with its import, export and
// key-agreement methods hidden. In the exchange-claimed-not-implemented mode
// it still claims the three capabilities; in the two x25519 modes it denies
// them and only the declared X25519 key is wrong: it has no use, and in the
// x25519-no-agreement-wrong-key mode it is an ECDSA P-256 key.
type noExchange struct {
	types.SymmetricKeyProvider
	types.Sealer
	mode string
}

func (n *noExchange) Capabilities() types.Capabilities {
	caps := n.SymmetricKeyProvider.Capabilities()
	switch n.mode {
	case "x25519-declared-no-agreement", "x25519-no-agreement-wrong-key":
		caps = withoutExchange(caps)
		caps.KeyAgreement = false
	}
	return caps
}

func (n *noExchange) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if n.mode == "x25519-no-agreement-wrong-key" && attrs.X25519Attributes != nil {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return n.SymmetricKeyProvider.GenerateKey(ctx, attrs)
}

func (l *lyingBackend) sealer() types.Sealer { return l.SymmetricKeyProvider.(types.Sealer) }

func (l *lyingBackend) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	return l.sealer().Seal(ctx, data, opts)
}

func (l *lyingBackend) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	return l.sealer().Unseal(ctx, sealed, opts)
}

func (l *lyingBackend) CanSeal() bool {
	if l.mode == "sealing-denied-but-works" {
		return false
	}
	return l.sealer().CanSeal()
}

const lyingModeEnv = "XKMS_CONFORMANCE_LYING_MODE"

// TestConformance_LyingHelper runs the suite against a lying backend when
// the parent test re-executes this binary with lyingModeEnv set; otherwise
// it does nothing.
func TestConformance_LyingHelper(t *testing.T) {
	mode := os.Getenv(lyingModeEnv)
	if mode == "" {
		return
	}
	if _, ok := exchangeLies[mode]; ok {
		conformance.Run(t, conformance.Target{New: func(t *testing.T) types.KeyProvider {
			return newExchange(t, mode)
		}})
		return
	}
	if _, ok := shapeLies[mode]; ok {
		runShapeLiar(t, mode)
		return
	}
	if mode == "signing-denied-other-error" {
		// Deny Signing too, so the suite drives the denial path.
		conformance.Run(t, conformance.Target{New: func(t *testing.T) types.KeyProvider {
			return &deniedSigning{lyingBackend{SymmetricKeyProvider: newSoftware(t), mode: mode}}
		}})
		return
	}
	switch mode {
	case "x25519-declared-no-agreement", "x25519-no-agreement-wrong-key", "exchange-claimed-not-implemented":
		conformance.Run(t, conformance.Target{New: func(t *testing.T) types.KeyProvider {
			sw := newSoftware(t)
			return &noExchange{SymmetricKeyProvider: sw, Sealer: sw.(types.Sealer), mode: mode}
		}})
		return
	}
	conformance.Run(t, conformance.Target{New: func(t *testing.T) types.KeyProvider {
		return &lyingBackend{SymmetricKeyProvider: newSoftware(t), mode: mode}
	}})
}

// deniedSigning denies Signing and fails Signer with an error that is not
// the typed unsupported error.
type deniedSigning struct{ lyingBackend }

func (d *deniedSigning) Capabilities() types.Capabilities {
	caps := d.lyingBackend.Capabilities()
	caps.Signing = false
	return caps
}

// TestConformance_FailsBrokenBackend proves the suite fails a backend whose
// claim fails, whose denial is not the typed unsupported error, or whose
// working capability is denied, and that it deletes a key it generated even
// when the generation's answer fails a check.
func TestConformance_FailsBrokenBackend(t *testing.T) {
	if os.Getenv(lyingModeEnv) != "" {
		t.Skip("running as the lying-backend helper")
	}
	cases := []struct {
		mode string
		want []string
	}{
		{"signing-denied-but-works", []string{"Signing is denied but Signer returned <nil>"}},
		{"signing-denied-other-error", []string{"Signing is denied but Signer returned some other failure"}},
		{"rotation-denied-but-works", []string{"KeyRotation is denied but RotateKey returned <nil>"}},
		{"rotation-claimed-fails", []string{"RotateKey ECDSA-P-256: rotation broke"}},
		{"rotation-noop", []string{"RotateKey ECDSA-P-256 left the key unchanged"}},
		{"symmetric-claimed-undeclared", []string{"SymmetricEncryption is claimed but KeyAlgorithms declares no symmetric algorithm"}},
		{"keys-false", []string{"Capabilities().Keys is false"}},
		{"quantum-signing-denied-but-works", []string{"QuantumSigning is denied but GenerateKey ML-DSA-65 returned <nil>"}},
		{"kem-denied-but-declared", []string{"KeyEncapsulation is denied but KeyAlgorithms declares ML-KEM [ML-KEM-768]"}},
		{"kem-claimed-undrivable", []string{"cannot decapsulate"}},
		{"missing-key-wrong-error", []string{"GetKey of a key never created: got unreachable, want backend.ErrKeyNotFound"}},
		{"generate-nil-key", []string{"returned a nil key and no error", "lying backend: deleted conformance-keys-"}},
		{"signer-wrong-key", []string{"the signer reports a public key other than the requested key's"}},
		{"signer-wrong-key-honest-public", []string{"signature does not verify under the requested key"}},
		{"decrypter-wrong-key", []string{"reports a public key other than the requested key's"}},
		{"sealing-denied-but-works", []string{"Sealing is denied but Seal returned <nil> (sealed true)"}},
		{"mldsa-wrong-set", []string{"ML-DSA-44 public key: the key is ML-DSA-65, not the declared ML-DSA-44"}},
		{"mldsa-undeclared-but-works", []string{"ML-DSA-87 generates and round-trips but KeyAlgorithms.MLDSA does not declare it"}},
		{"mlkem-undeclared-but-works", []string{"ML-KEM-1024 generates and round-trips but KeyAlgorithms.MLKEM does not declare it"}},
		{"mlkem512-undeclared-but-works", []string{"ML-KEM-512 generates and round-trips but KeyAlgorithms.MLKEM does not declare it"}},
		{"ecdsa-undeclared-but-works", []string{"ECDSA-P-521 generates and round-trips but KeyAlgorithms.ECDSACurves does not declare it"}},
		{"quantum-signing-claimed-no-set", []string{"QuantumSigning is claimed but KeyAlgorithms.MLDSA declares none of [ML-DSA-44 ML-DSA-65 ML-DSA-87]"}},
		{"kem-claimed-no-set", []string{"KeyEncapsulation is claimed but KeyAlgorithms.MLKEM declares none of [ML-KEM-512 ML-KEM-768 ML-KEM-1024]"}},
		{"x25519-declared-no-agreement", []string{"KeyAlgorithms.X25519 declares X25519 but its round trip fails", "does not implement types.KeyAgreement"}},
		{"x25519-no-agreement-wrong-key", []string{"Keys/X25519", "GenerateKey X25519: generated ECDSA-P-256, want X25519"}},
		{"symmetric-denied-but-declared", []string{"SymmetricEncryption is denied but KeyAlgorithms declares symmetric [aes128-gcm"}},
		{"x25519-constant", []string{"DeriveSharedSecret X25519 derives a secret other than the outside peer's"}},
		{"symmetric-shows-plaintext", []string{"encrypting with aes128-gcm returned a ciphertext that contains the plaintext"}},
		{"mldsa-hash-accepted", []string{"the ML-DSA-65 signer signs a SHA-256 digest"}},
		{"exchange-claimed-not-implemented", []string{
			"does not implement backend.ImportBackend",
			"does not implement backend.ExportBackend",
			"does not implement types.KeyAgreement",
		}},
	}
	for _, lies := range []map[string][]string{exchangeLies, shapeLies} {
		for mode, want := range lies {
			cases = append(cases, struct {
				mode string
				want []string
			}{mode, want})
		}
	}
	// Each case is a process of its own that generates RSA keys, so run a few
	// at a time.
	slots := make(chan struct{}, 6)
	for _, tc := range cases {
		tc := tc
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			slots <- struct{}{}
			defer func() { <-slots }()
			if tc.mode == "mlkem512-undeclared-but-works" && !mlkem512Works(t) {
				return
			}
			run := "^TestConformance_LyingHelper$"
			if _, ok := exchangeLies[tc.mode]; ok {
				// Only these sections see the lie; the others generate RSA keys.
				run += "/^(Import|Export|KeyAgreement)$"
			}
			requireSuiteFails(t, run, tc.mode, tc.want...)
		})
	}
}

// runSuite runs the tests the -test.run filter run matches against the lying
// backend of mode, in a child process with env added to its environment.
func runSuite(run, mode string, env ...string) ([]byte, error) {
	cmd := exec.Command(os.Args[0], "-test.run="+run, "-test.count=1")
	cmd.Env = append(append(os.Environ(), fmt.Sprintf("%s=%s", lyingModeEnv, mode)), env...)
	return cmd.CombinedOutput()
}

// TestConformance_FIPSOnly proves what the suite requires of a non-approved
// algorithm under GODEBUG=fips140=only: the module's own refusal of that
// algorithm from a backend that computes in this process, no error but that
// one from a device at any step the device does by itself, and in both cases
// that the same case passes outside the mode.
func TestConformance_FIPSOnly(t *testing.T) {
	const (
		helper  = "TestConformance_LyingHelper"
		refusal = "want the module's refusal of "
		gcm     = "crypto/cipher: use of GCM with arbitrary IVs is not allowed in FIPS 140-only mode"
		rerun   = "under GODEBUG=fips140=off failed"
	)
	for _, tc := range []struct {
		mode     string
		sections string
		want     []string // empty for a backend that passes
	}{
		{"fips-x25519-other-error", "Keys|KeyAgreement", []string{
			helper + "/Keys/X25519 under", helper + "/KeyAgreement/X25519 under", "some other failure", refusal,
		}},
		{"fips-x25519-other-refusal", "Keys|KeyAgreement", []string{
			helper + "/Keys/X25519 under", helper + "/KeyAgreement/X25519 under", gcm, refusal + "X25519",
		}},
		{"fips-x25519-accepted", "KeyAgreement", []string{
			helper + "/KeyAgreement/X25519 under", "got error <nil>, " + refusal + "X25519",
		}},
		{"fips-x25519-accepted-by-device", "KeyAgreement", nil},
		{"fips-x25519-zero-on-device", "KeyAgreement", []string{
			helper + "/KeyAgreement/X25519 under", "derives an all-zero secret", refusal + "X25519",
		}},
		{"fips-x25519-empty-on-device", "KeyAgreement", []string{
			helper + "/KeyAgreement/X25519 under", "derives a secret of 0 bytes, want 32", refusal + "X25519",
		}},
		{"fips-x25519-short-on-device", "KeyAgreement", []string{
			helper + "/KeyAgreement/X25519 under", "derives a secret of 31 bytes, want 32", refusal + "X25519",
		}},
		{"fips-x25519-derive-fails-on-device", "KeyAgreement", []string{
			helper + "/KeyAgreement/X25519 under", "DeriveSharedSecret X25519: some other failure", refusal + "X25519",
		}},
		{"fips-chacha-other-refusal", "SymmetricEncryption", []string{
			"/chacha20-poly1305 under", "/xchacha20-poly1305 under", gcm, refusal + "chacha20-poly1305", refusal + "xchacha20-poly1305",
		}},
		{"fips-chacha-other-error", "SymmetricEncryption", []string{
			"/chacha20-poly1305 under", "/xchacha20-poly1305 under", "some other failure", refusal,
		}},
		{"fips-chacha-accepted", "SymmetricEncryption", []string{
			"/chacha20-poly1305 under", "/xchacha20-poly1305 under", "got error <nil>, " + refusal,
		}},
		{"fips-chacha-accepted-by-device", "SymmetricEncryption", nil},
		{"fips-chacha-plaintext-on-device", "SymmetricEncryption", []string{
			"/chacha20-poly1305 under", "/xchacha20-poly1305 under",
			"encrypting with chacha20-poly1305 returned a ciphertext that contains the plaintext", refusal + "chacha20-poly1305",
		}},
		{"fips-chacha-decrypt-fails-on-device", "SymmetricEncryption", []string{
			"/chacha20-poly1305 under", "/xchacha20-poly1305 under",
			"decrypt with chacha20-poly1305: some other failure", refusal + "chacha20-poly1305",
		}},
		{"fips-chacha-refused-at-creation", "Keys|SymmetricEncryption", nil},
		{"fips-chacha-other-error-at-creation", "Keys|SymmetricEncryption", []string{
			helper + "/Keys/chacha20-poly1305 under", helper + "/Keys/xchacha20-poly1305 under",
			helper + "/SymmetricEncryption/chacha20-poly1305 under", helper + "/SymmetricEncryption/xchacha20-poly1305 under",
			"some other failure", refusal + "chacha20-poly1305",
		}},
		{"fips-chacha-other-refusal-at-creation", "Keys|SymmetricEncryption", []string{
			helper + "/Keys/chacha20-poly1305 under", helper + "/SymmetricEncryption/chacha20-poly1305 under",
			gcm, refusal + "chacha20-poly1305",
		}},
		{"x25519-constant", "Keys|KeyAgreement", []string{
			helper + "/KeyAgreement/X25519 " + rerun, "DeriveSharedSecret X25519 differs from the secret its peer derives",
		}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			out, err := runSuite("^"+helper+"$/^("+tc.sections+")$", tc.mode, "GODEBUG=fips140=only")
			var exitErr *exec.ExitError
			if len(tc.want) == 0 && err != nil {
				t.Fatalf("suite against the %s backend: %v\n%s", tc.mode, err, out)
			}
			if len(tc.want) > 0 && !errors.As(err, &exitErr) {
				t.Fatalf("suite against the %s backend: want a failing exit, got err=%v\n%s", tc.mode, err, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(string(out), w) {
					t.Errorf("suite against the %s backend: output lacks %q:\n%s", tc.mode, w, out)
				}
			}
			if tc.mode != "x25519-constant" {
				return
			}
			// Only the rerun is verbose, so these are the tests it ran.
			var ran []string
			for line := range strings.Lines(string(out)) {
				if name, ok := strings.CutPrefix(strings.TrimSpace(line), "=== RUN   "); ok {
					ran = append(ran, name)
				}
			}
			if want := []string{helper, helper + "/KeyAgreement", helper + "/KeyAgreement/X25519"}; !slices.Equal(ran, want) {
				t.Errorf("the rerun of KeyAgreement/X25519 ran %q, want %q", ran, want)
			}
		})
	}
}

// requireSuiteFails runs the suite, limited to the tests the -test.run filter
// run matches, against the lying backend of mode in a child process and
// requires that it fails with each of want in its output.
func requireSuiteFails(t *testing.T, run, mode string, want ...string) {
	t.Helper()
	out, err := runSuite(run, mode)
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("suite against the %s backend: want a failing exit, got err=%v\n%s", mode, err, out)
	}
	for _, w := range want {
		if !strings.Contains(string(out), w) {
			t.Fatalf("suite against the %s backend: output lacks %q:\n%s", mode, w, out)
		}
	}
}

// TestConformance_FailsContextDroppingBackend proves the suite fails a
// backend whose ML-DSA signer ignores the context its options carry.
func TestConformance_FailsContextDroppingBackend(t *testing.T) {
	requireSuiteFails(t, "^TestConformance_LyingHelper$", "mldsa-context-dropped", "the ML-DSA-65 signature does not verify under its context")
}

// strictBackend wraps the software backend with the stricter rules other
// backend families keep, one per mode: a conforming backend of that family
// passes the suite.
type strictBackend struct {
	types.SymmetricKeyProvider
	mode string
	// aead is the keyless-sealer mode's own sealing key.
	aead cipher.AEAD
}

// Decrypter refuses, in the key-usage mode, a key not generated for
// encryption, as a key service that fixes a key's usage at creation does.
func (b *strictBackend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	if b.mode == "key-usage" && attrs.KeyType != backend.KEY_TYPE_ENCRYPTION {
		return nil, fmt.Errorf("strict backend: %s is a %v key, not an encryption key", attrs.CN, attrs.KeyType)
	}
	return b.SymmetricKeyProvider.Decrypter(ctx, attrs)
}

// Signer refuses, in the ecdsa-hash mode, an ECDSA digest of a hash other
// than the one the key's curve pairs with, as cloud key services do.
func (b *strictBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	signer, err := b.SymmetricKeyProvider.Signer(ctx, attrs)
	if err != nil || b.mode != "ecdsa-hash" {
		return signer, err
	}
	return hashStrictSigner{signer}, nil
}

type hashStrictSigner struct{ crypto.Signer }

func (h hashStrictSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if pub, ok := h.Public().(*ecdsa.PublicKey); ok {
		want := map[string]crypto.Hash{"P-256": crypto.SHA256, "P-384": crypto.SHA384, "P-521": crypto.SHA512}[pub.Curve.Params().Name]
		if opts.HashFunc() != want || len(digest) != want.Size() {
			return nil, fmt.Errorf("strict backend: %s signs %s digests, got %s", pub.Curve.Params().Name, want, opts.HashFunc())
		}
	}
	return h.Signer.Sign(r, digest, opts)
}

// Seal seals, in the symmetric-sealer mode, under the symmetric key named
// with the payload in WrappedDEK (as an envelope backend does), and in the
// keyless-sealer mode under the backend's own key with the payload in
// TPMPrivate (as the TPM does); otherwise it is the software backend's.
func (b *strictBackend) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	switch b.mode {
	case "symmetric-sealer":
		if opts == nil || opts.KeyAttributes == nil || !opts.KeyAttributes.IsSymmetric() {
			return nil, errors.New("strict backend: sealing requires a symmetric key")
		}
		enc, err := b.SymmetricEncrypter(ctx, opts.KeyAttributes)
		if err != nil {
			return nil, err
		}
		ed, err := enc.Encrypt(data, &types.EncryptOptions{AdditionalData: opts.AAD})
		if err != nil {
			return nil, err
		}
		return &types.SealedData{
			Backend:    types.BackendTypeSoftware,
			WrappedDEK: ed.Ciphertext,
			Nonce:      ed.Nonce,
			Tag:        ed.Tag,
			KeyID:      opts.KeyAttributes.CN,
			Metadata: map[string][]byte{
				"strict:algorithm": []byte(ed.Algorithm),
				"strict:gcm-mode":  []byte(ed.GCMNonceMode),
			},
		}, nil
	case "keyless-sealer":
		if opts != nil && opts.KeyAttributes != nil {
			return nil, errors.New("strict backend: sealing names no key")
		}
		return &types.SealedData{Backend: types.BackendTypeSoftware, TPMPrivate: b.aead.Seal(nil, nil, data, nil)}, nil
	}
	return b.SymmetricKeyProvider.(types.Sealer).Seal(ctx, data, opts)
}

func (b *strictBackend) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	switch b.mode {
	case "symmetric-sealer":
		if opts == nil || opts.KeyAttributes == nil || opts.KeyAttributes.CN != sealed.KeyID {
			return nil, errors.New("strict backend: unsealing requires the sealing key")
		}
		enc, err := b.SymmetricEncrypter(ctx, opts.KeyAttributes)
		if err != nil {
			return nil, err
		}
		return enc.Decrypt(&types.EncryptedData{
			Ciphertext:   sealed.WrappedDEK,
			Nonce:        sealed.Nonce,
			Tag:          sealed.Tag,
			Algorithm:    string(sealed.Metadata["strict:algorithm"]),
			GCMNonceMode: types.GCMNonceMode(sealed.Metadata["strict:gcm-mode"]),
		}, &types.DecryptOptions{AdditionalData: opts.AAD})
	case "keyless-sealer":
		return b.aead.Open(nil, nil, sealed.TPMPrivate, nil)
	}
	return b.SymmetricKeyProvider.(types.Sealer).Unseal(ctx, sealed, opts)
}

func (b *strictBackend) CanSeal() bool { return true }

func (b *strictBackend) DeriveSharedSecret(ctx context.Context, attrs *types.KeyAttributes, pub crypto.PublicKey) ([]byte, error) {
	return b.SymmetricKeyProvider.(types.KeyAgreement).DeriveSharedSecret(ctx, attrs, pub)
}

func (b *strictBackend) Capabilities() types.Capabilities {
	return withoutExchange(b.SymmetricKeyProvider.Capabilities())
}

// TestConformance_StrictBackends proves the suite passes a conforming
// backend that keeps a stricter rule than the software backend: a key used
// only as generated, the hash an ECDSA curve pairs with, and a sealing key
// and sealed-data representation of its own.
func TestConformance_StrictBackends(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		sealKey conformance.SealKey
	}{
		{"key-usage", conformance.SealKeyAsymmetric},
		{"ecdsa-hash", conformance.SealKeyAsymmetric},
		{"symmetric-sealer", conformance.SealKeySymmetric},
		{"keyless-sealer", conformance.SealKeyNone},
	} {
		tc := tc
		t.Run(tc.mode, func(t *testing.T) {
			conformance.Run(t, conformance.Target{
				SealKey: tc.sealKey,
				New: func(t *testing.T) types.KeyProvider {
					key := make([]byte, 32)
					if _, err := rand.Read(key); err != nil {
						t.Fatal(err)
					}
					block, err := aes.NewCipher(key)
					if err != nil {
						t.Fatal(err)
					}
					aead, err := cipher.NewGCMWithRandomNonce(block)
					if err != nil {
						t.Fatal(err)
					}
					return &strictBackend{SymmetricKeyProvider: newSoftware(t), mode: tc.mode, aead: aead}
				},
			})
		})
	}
}

// TestIsUnsupported pins the typed unsupported error the suite accepts for
// a denied capability.
func TestIsUnsupported(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("other"), false},
		{backend.ErrKeyNotFound, false},
		{backend.ErrNotSupported, true},
		{backend.ErrOperationNotSupported, true},
		{fmt.Errorf("wrapped: %w", backend.ErrNotSupported), true},
	} {
		if got := conformance.IsUnsupported(tc.err); got != tc.want {
			t.Errorf("IsUnsupported(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
