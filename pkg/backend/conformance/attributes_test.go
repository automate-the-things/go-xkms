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
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/conformance"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/ecies"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// attributeSections are the sections attributeBackend alters.
const attributeSections = "/^(ECIES|Attestation|HardwareBacked|SecurityLevel)$"

// attributeLies maps each way attributeBackend misbehaves to the failures
// the suite must report.
var attributeLies = map[string][]string{
	"attest-denied-but-works": {"Attestation is denied but AttestKey returned <nil>"},
	"attest-missing-key":      {"AttestKey attested a key never created"},
	"attest-missing-wrong-error": {
		"AttestKey of a key never created returned the device is busy, want backend.ErrKeyNotFound",
	},
	"attest-first-shape-only": {
		"AttestKey RSA-2048: the statement reports a key other than the requested one",
		"AttestKey ML-DSA-65: the statement reports a key other than the requested one",
	},
	"attest-nil":             {"a nil statement and no error"},
	"attest-other-type":      {"the statement is a string, which needs a Target.CheckAttestation"},
	"attest-other-key":       {"the statement reports a key other than the requested one"},
	"attest-self-signed":     {"the attested key signed its own statement"},
	"attest-bad-signature":   {"the statement's signature"},
	"attest-stale-nonce":     {"the signed data does not hold the nonce"},
	"attest-rewrites-nonce":  {"the signed data does not hold the nonce"},
	"attest-unnamed-key":     {"the signed data does not hold the attested public key"},
	"attest-no-data":         {"the statement carries no signed data"},
	"ecies-denied-but-works": {"ECIES is denied but EncryptECIES returned <nil>"},
	"ecies-denied-decrypts":  {"ECIES is denied but DecryptECIES returned"},
	"ecies-plaintext":        {"EncryptECIES ECDSA-P-256 left the plaintext in the clear"},
	"ecies-unauthenticated": {
		"DecryptECIES ECDSA-P-256 accepted a tampered ciphertext",
		"DecryptECIES ECDSA-P-256 accepted other additional data",
		"DecryptECIES ECDSA-P-256 decrypted under a key the data was not encrypted to",
	},
	"ecies-ignores-first":         {"DecryptECIES ECDSA-P-256 accepted a tampered ciphertext: its first byte was changed"},
	"ecies-ignores-middle":        {"DecryptECIES ECDSA-P-256 accepted a tampered ciphertext: its middle byte was changed"},
	"ecies-ignores-last":          {"DecryptECIES ECDSA-P-256 accepted a tampered ciphertext: its last byte was changed"},
	"ecies-rewrites-plaintext":    {"DecryptECIES ECDSA-P-256 returned other plaintext"},
	"ecies-rewrites-aad":          {"DecryptECIES ECDSA-P-256: "},
	"ecies-spoils-ciphertext":     {"DecryptECIES ECDSA-P-256 accepted a tampered ciphertext: its last byte was changed"},
	"hardware-releases-generated": {"GenerateKey ECDSA-P-256 released the private key"},
	"hardware-releases-stored":    {"GetKey ECDSA-P-256 released the private key"},
	"hardware-releases-rsa-3072": {
		"GenerateKey RSA-3072 released the private key",
		"GetKey RSA-3072 released the private key",
	},
	"hardware-releases-all-but-ecdsa": {
		"GenerateKey RSA-2048 released the private key",
		"GetKey Ed25519 released the private key",
		"GetKey ML-DSA-65 released the private key",
		"GetKey ML-KEM-768 released the private key",
		"GetKey X25519 released the private key",
		"GetSymmetricKey aes128-gcm released the private key",
	},
	"hardware-releases-ecdh": {
		"GenerateKey X25519 released the private key (*ecdh.PrivateKey)",
		"GetKey X25519 released the private key (*ecdh.PrivateKey)",
	},
	"hardware-level-low":  {"HardwareBacked is claimed but SecurityLevel is Low"},
	"software-level-high": {"SecurityLevel 2 is hardware protection but HardwareBacked is denied"},
	"level-undeclared":    {"SecurityLevel 4 is not a declared level"},
}

// invert flips every bit of b in place, in the slice of whoever passed it.
func invert(b []byte) {
	for i := range b {
		b[i] = ^b[i]
	}
}

// handle uses a private key without releasing it.
type handle struct{ crypto.Signer }

// attributeBackend is the software backend made to attest, to do ECIES and to
// report hardware, altered as mode names. "honest" does all of it correctly
// and "refuses" denies Attestation and ECIES with the typed error.
type attributeBackend struct {
	*software.SoftwareBackend
	mode   string
	device *ecdsa.PrivateKey
}

func newAttribute(t *testing.T, mode string) *attributeBackend {
	t.Helper()
	sb, ok := newSoftware(t).(*software.SoftwareBackend)
	if !ok {
		t.Fatal("software.NewBackend did not return a *software.SoftwareBackend")
	}
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &attributeBackend{SoftwareBackend: sb, mode: mode, device: device}
}

func (b *attributeBackend) Capabilities() types.Capabilities {
	caps := b.SoftwareBackend.Capabilities()
	caps.Attestation, caps.ECIES, caps.HardwareBacked = true, true, true
	caps.SecurityLevel = types.SecurityLevelHigh
	switch b.mode {
	case "refuses":
		caps.Attestation, caps.ECIES = false, false
	case "attest-denied-but-works":
		caps.Attestation = false
	case "ecies-denied-but-works", "ecies-denied-decrypts":
		caps.ECIES = false
	case "hardware-level-low":
		caps.SecurityLevel = types.SecurityLevelLow
	case "software-level-high":
		caps.HardwareBacked = false
	case "level-undeclared":
		caps.SecurityLevel = types.SecurityLevelVeryHigh + 1
	}
	return caps
}

// releases reports whether the mode hands out the key named attrs itself;
// always is the mode that does so for every key of the calling method.
func (b *attributeBackend) releases(attrs *types.KeyAttributes, always string) bool {
	switch b.mode {
	case always:
		return true
	case "hardware-releases-rsa-3072":
		return attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize == types.RSAKeySize3072
	case "hardware-releases-all-but-ecdsa":
		return attrs.KeyAlgorithm != x509.ECDSA
	}
	return false
}

// publicHandle names an X25519 key by its public half.
type publicHandle struct{ public crypto.PublicKey }

func (h publicHandle) Public() crypto.PublicKey { return h.public }

// hide returns a handle that does what key does and does not hold it. The mode
// "hardware-releases-ecdh" hands out an X25519 key as the standard library's.
func (b *attributeBackend) hide(key crypto.PrivateKey) (crypto.PrivateKey, error) {
	if k, ok := key.(interface{ PrivateKey() *ecdh.PrivateKey }); ok && b.mode == "hardware-releases-ecdh" {
		return k.PrivateKey(), nil
	}
	if signer, ok := key.(crypto.Signer); ok {
		return handle{signer}, nil
	}
	half, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok {
		return nil, fmt.Errorf("a %T has no public half", key)
	}
	if dec, ok := key.(conformance.Decapsulator); ok {
		return mixedKEM{Decapsulator: dec, public: half.Public()}, nil
	}
	return publicHandle{half.Public()}, nil
}

func (b *attributeBackend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := b.SoftwareBackend.GenerateKey(ctx, attrs)
	if err != nil || b.releases(attrs, "hardware-releases-generated") {
		return key, err
	}
	return b.hide(key)
}

func (b *attributeBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := b.SoftwareBackend.GetKey(ctx, attrs)
	if err != nil || b.releases(attrs, "hardware-releases-stored") {
		return key, err
	}
	return b.hide(key)
}

func (b *attributeBackend) GenerateSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	key, err := b.SoftwareBackend.GenerateSymmetricKey(ctx, attrs)
	if err != nil || b.releases(attrs, "hardware-releases-generated") {
		return key, err
	}
	return opaqueKey{key}, nil
}

func (b *attributeBackend) GetSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	key, err := b.SoftwareBackend.GetSymmetricKey(ctx, attrs)
	if err != nil || b.releases(attrs, "hardware-releases-stored") {
		return key, err
	}
	return opaqueKey{key}, nil
}

func (b *attributeBackend) AttestKey(ctx context.Context, attrs *types.KeyAttributes, nonce []byte) (any, error) {
	switch b.mode {
	case "refuses":
		return nil, backend.ErrOperationNotSupported
	case "attest-nil":
		return (*attestation.AttestationStatement)(nil), nil
	}
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		switch b.mode {
		case "attest-missing-key":
			return &attestation.AttestationStatement{}, nil
		case "attest-missing-wrong-error":
			return nil, errors.New("the device is busy")
		}
		return nil, err
	}
	if b.mode == "attest-other-type" {
		return "statement", nil
	}
	attested, attesting := signer.Public(), crypto.Signer(b.device)
	switch b.mode {
	case "attest-other-key":
		attested = b.device.Public()
	case "attest-first-shape-only":
		if attrs.KeyAlgorithm != x509.ECDSA {
			attested = b.device.Public()
		}
	case "attest-self-signed":
		attesting = signer
	case "attest-stale-nonce":
		nonce = make([]byte, len(nonce))
	case "attest-rewrites-nonce":
		invert(nonce)
	}
	encodable := attested
	if k, ok := attested.(*quantum.MLDSAPublicKey); ok {
		if encodable, err = k.MLDSA(); err != nil {
			return nil, err
		}
	}
	spki, err := x509.MarshalPKIXPublicKey(encodable)
	if err != nil {
		return nil, err
	}
	data := append(append([]byte("attested:"), nonce...), spki...)
	if b.mode == "attest-unnamed-key" {
		data = append([]byte("attested:"), nonce...)
	}
	digest := sha256.Sum256(data)
	sig, err := attesting.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	switch b.mode {
	case "attest-bad-signature":
		data[0] ^= 0x01
	case "attest-no-data":
		data = nil
	}
	return &attestation.AttestationStatement{
		Format:             "test",
		AttestingKeyPublic: attesting.Public(),
		Signature:          sig,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		AttestedKeyPublic:  attested,
		AttestationData:    data,
		Nonce:              nonce,
	}, nil
}

func (b *attributeBackend) EncryptECIES(pub crypto.PublicKey, plaintext, aad []byte) ([]byte, error) {
	switch b.mode {
	case "refuses", "ecies-denied-decrypts":
		return nil, backend.ErrOperationNotSupported
	case "ecies-plaintext":
		return append([]byte("sealed:"), plaintext...), nil
	case "ecies-unauthenticated":
		out := make([]byte, len(plaintext))
		for i := range plaintext {
			out[i] = ^plaintext[i]
		}
		return out, nil
	case "ecies-rewrites-plaintext":
		invert(plaintext)
	case "ecies-rewrites-aad":
		invert(aad)
	}
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("ECIES to a %T", pub)
	}
	sealed, err := ecies.Encrypt(rand.Reader, key, plaintext, aad)
	if err != nil {
		return nil, err
	}
	if at := b.unread(len(sealed) + 1); at >= 0 {
		sealed = slices.Insert(sealed, at, 0)
	}
	return sealed, nil
}

// unread returns the index of the byte DecryptECIES drops without looking at
// it, in a ciphertext of size bytes, or -1 when the mode drops none.
func (b *attributeBackend) unread(size int) int {
	switch b.mode {
	case "ecies-ignores-first":
		return 0
	case "ecies-ignores-middle":
		return size / 2
	case "ecies-ignores-last", "ecies-spoils-ciphertext":
		return size - 1
	}
	return -1
}

func (b *attributeBackend) DecryptECIES(attrs *types.KeyAttributes, ciphertext, aad []byte) ([]byte, error) {
	switch b.mode {
	case "refuses":
		return nil, backend.ErrOperationNotSupported
	case "ecies-unauthenticated":
		return b.EncryptECIES(nil, ciphertext, nil)
	case "ecies-spoils-ciphertext":
		defer clear(ciphertext)
	}
	key, err := b.SoftwareBackend.GetKey(context.Background(), attrs)
	if err != nil {
		return nil, err
	}
	private, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("ECIES with a %T", key)
	}
	if at := b.unread(len(ciphertext)); at >= 0 {
		ciphertext = slices.Delete(slices.Clone(ciphertext), at, at+1)
	}
	return ecies.Decrypt(private, ciphertext, aad)
}

// TestConformance_Attributes passes a backend that attests, does ECIES and
// keeps its keys in hardware, and one that denies the first two with the
// typed unsupported error.
func TestConformance_Attributes(t *testing.T) {
	for _, mode := range []string{"honest", "refuses"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			conformance.Run(t, conformance.Target{
				New: func(t *testing.T) types.KeyProvider { return newAttribute(t, mode) },
			})
		})
	}
}

// TestConformance_CheckAttestation proves Target.CheckAttestation replaces
// the default check: a statement of the backend's own type, which the default
// refuses, passes under the check that reads it. Whether the check was called
// is a subtest beside the suite's, so a run that selects one case of the suite
// does not require the call.
func TestConformance_CheckAttestation(t *testing.T) {
	called := false
	t.Run("Suite", func(t *testing.T) {
		conformance.Run(t, conformance.Target{
			New: func(t *testing.T) types.KeyProvider { return newAttribute(t, "attest-other-type") },
			CheckAttestation: func(statement any, key crypto.PublicKey, nonce []byte) error {
				called = true
				if statement != "statement" || key == nil || len(nonce) == 0 {
					return fmt.Errorf("got statement %v, key %T, nonce of %d bytes", statement, key, len(nonce))
				}
				return nil
			},
		})
	})
	t.Run("Called", func(t *testing.T) {
		if !called {
			t.Fatal("the suite did not call Target.CheckAttestation")
		}
	})
}

const attributeModeEnv = "XKMS_CONFORMANCE_ATTRIBUTE_MODE"

// unimplemented claims Attestation and ECIES with neither's methods.
type unimplemented struct{ types.SymmetricKeyProvider }

func (u unimplemented) Capabilities() types.Capabilities {
	caps := u.SymmetricKeyProvider.Capabilities()
	caps.Attestation, caps.ECIES = true, true
	return caps
}

// TestConformance_AttributeHelper runs the suite against a misbehaving
// backend when the parent test re-executes this binary with attributeModeEnv
// set; otherwise it does nothing.
func TestConformance_AttributeHelper(t *testing.T) {
	mode := os.Getenv(attributeModeEnv)
	if mode == "" {
		return
	}
	conformance.Run(t, conformance.Target{New: func(t *testing.T) types.KeyProvider {
		if mode == "unimplemented" {
			return unimplemented{newSoftware(t)}
		}
		return newAttribute(t, mode)
	}})
}

// TestConformance_FailsBrokenAttributes proves each section fails a backend
// that breaks the capability it covers.
func TestConformance_FailsBrokenAttributes(t *testing.T) {
	cases := map[string][]string{"unimplemented": {
		"does not implement types.AttestingKeyProvider",
		"does not implement types.ECIESEncrypter and types.ECIESDecrypter",
	}}
	for mode, want := range attributeLies {
		cases[mode] = want
	}
	for mode, wants := range cases {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			requireSuiteFails(t, "^TestConformance_AttributeHelper$"+attributeSections, attributeModeEnv, mode, wants...)
		})
	}
}
