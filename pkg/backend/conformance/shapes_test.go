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
	"symmetric-delete-noop":     {"GetSymmetricKey aes128-gcm after DeleteKey: got <nil>"},
	"symmetric-get-other-key":   {"GetSymmetricKey aes128-gcm returned a different key from GenerateSymmetricKey"},
	"symmetric-wrong-size":      {"the key is aes128-gcm of 128 bits, want aes256-gcm of 256"},
	"symmetric-undeclared":      {"Capabilities() declares no key shape the suite can generate"},
	"symmetric-claims-signing":  {"Signing is claimed but KeyAlgorithms declares no key shape that signs"},
	"symmetric-rotation-noop":   {"RotateKey aes128-gcm left the key unchanged"},
	"symmetric-opaque":          {"nothing shows the rotation changed it", "nothing shows it is the imported one", "nothing shows the export holds it"},
	"symmetric-import-other":    {"ImportKey accepted tampered wrapped key material", "GetSymmetricKey after ImportKey returned a key other than the imported one"},
	"symmetric-export-other":    {"ExportKeyTo aes128-gcm released a key other than the requested one"},
	"symmetric-accepts-tamper":  {"Decrypt aes128-gcm accepted a tampered ciphertext"},
	"symmetric-rotation-breaks": {"aes128-gcm after RotateKey: SymmetricEncrypter aes128-gcm: rotated away"},
	"quantum-rotation-noop":     {"RotateKey ML-DSA-44 left the key unchanged"},
	"quantum-signer-other-key":  {"the signer reports a public key other than the requested key's"},
	"quantum-get-other-kem":     {"GetKey ML-KEM-768 returned a different key from GenerateKey"},
	"quantum-claims-import":     {"does not implement backend.ImportBackend"},
}

// newShapeLiar returns the backend mode names and the store type its keys
// are stored under.
func newShapeLiar(t *testing.T, mode string) (types.KeyProvider, types.StoreType) {
	t.Helper()
	if _, ok := shapeLies[mode]; !ok {
		t.Fatalf("no such mode %q", mode)
	}
	if mode[:len("quantum-")] == "quantum-" {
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
	return &symmetricLiar{Backend: sb, mode: mode}, types.StoreSoftware
}

// symmetricLiar is the symmetric backend with one behaviour altered as mode
// names.
type symmetricLiar struct {
	*symmetric.Backend
	mode    string
	rotated bool
}

func (l *symmetricLiar) Capabilities() types.Capabilities {
	caps := l.Backend.Capabilities()
	switch l.mode {
	case "symmetric-undeclared":
		caps.KeyAlgorithms.Symmetric = nil
	case "symmetric-claims-signing":
		caps.Signing = true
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
	case l.mode == "symmetric-opaque":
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
	case l.mode == "symmetric-opaque":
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
	enc, err := l.Backend.SymmetricEncrypter(ctx, attrs)
	if err == nil && l.mode == "symmetric-accepts-tamper" {
		return &forgivingEncrypter{SymmetricEncrypter: enc}, nil
	}
	return enc, err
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
}

func (l *quantumLiar) Capabilities() types.Capabilities {
	caps := l.QuantumBackend.Capabilities()
	if l.mode == "quantum-claims-import" {
		caps.Import = true
	}
	return caps
}

func (l *quantumLiar) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if l.mode == "quantum-rotation-noop" {
		return nil
	}
	return l.QuantumBackend.RotateKey(ctx, attrs)
}

// otherKey generates another key of the shape attrs names.
func (l *quantumLiar) otherKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	other := *attrs
	other.CN += "-other"
	return l.QuantumBackend.GenerateKey(ctx, &other)
}

func (l *quantumLiar) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := l.QuantumBackend.GetKey(ctx, attrs)
	if err == nil && l.mode == "quantum-get-other-kem" && attrs.QuantumAttributes.Algorithm.IsKEM() {
		return l.otherKey(ctx, attrs)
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
