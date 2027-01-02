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
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/x25519"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// attestationNonceSize is the size of the challenge the Attestation section
// sends: a TPM 2.0 qualifying-data field holds it whole.
const attestationNonceSize = 32

// hardwareBacked proves the HardwareBacked capability: a backend that claims
// it never hands out a key itself, only a handle that uses it, whichever of
// its declared shapes the key has and whether it was generated or fetched.
func (s *suite) hardwareBacked(t *testing.T) {
	if !s.caps.HardwareBacked {
		return
	}
	shapes := s.shapes()
	if len(shapes) == 0 {
		t.Fatal("conformance: no declared key shape to drive HardwareBacked")
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			if !s.runsHere(t, sh) {
				return
			}
			attrs, key, _ := s.generateKey(t, sh, "hardware", backend.KEY_TYPE_SIGNING)
			if releasesKey(key) {
				t.Errorf("conformance: HardwareBacked is claimed but %s %s released the private key (%T)", sh.op("GenerateKey"), sh.name, key)
			}
			got, err := s.fetch(s.ctx(t), sh, attrs)
			if err != nil {
				t.Fatalf("conformance: %s %s: %v", sh.op("GetKey"), sh.name, err)
			}
			if releasesKey(got) {
				t.Errorf("conformance: HardwareBacked is claimed but %s %s released the private key (%T)", sh.op("GetKey"), sh.name, got)
			}
		})
	}
}

// releasesKey reports whether key holds private or symmetric key material in
// the clear rather than a handle to it. It knows the standard library's
// private keys, the X25519 key of this module, a post-quantum key that
// exports its secret, and a types.SymmetricKey whose Raw returns the key.
func releasesKey(key any) bool {
	switch k := key.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey, *ed25519.PrivateKey,
		*ecdh.PrivateKey, *x25519.PrivateKeyStorage,
		*mldsa.PrivateKey, *mlkem.DecapsulationKey768, *mlkem.DecapsulationKey1024:
		return true
	case interface{ ExportSecretKey() []byte }:
		secret := k.ExportSecretKey()
		defer secure.Wipe(secret)
		return len(secret) > 0
	case types.SymmetricKey:
		raw, err := k.Raw()
		defer secure.Wipe(raw)
		return err == nil
	}
	return false
}

// securityLevel proves the SecurityLevel field agrees with HardwareBacked: a
// level is one types declares, SecurityLevelLow is software-only protection,
// and SecurityLevelHigh and above are local hardware. SecurityLevelMedium is
// a remote key service, which may or may not be hardware-backed.
func (s *suite) securityLevel(t *testing.T) {
	level := s.caps.SecurityLevel
	switch {
	case level > types.SecurityLevelVeryHigh:
		t.Fatalf("conformance: SecurityLevel %d is not a declared level", level)
	case s.caps.HardwareBacked && level == types.SecurityLevelLow:
		t.Fatal("conformance: HardwareBacked is claimed but SecurityLevel is Low, which is software-only protection")
	case !s.caps.HardwareBacked && level >= types.SecurityLevelHigh:
		t.Fatalf("conformance: SecurityLevel %d is hardware protection but HardwareBacked is denied", level)
	}
}

// attestation proves the Attestation capability: a claimed backend attests a
// key of every declared shape that can sign, with signed evidence that carries
// the caller's nonce and names that key, and reports a key it does not hold as
// backend.ErrKeyNotFound. A denying backend either has no AttestKey or refuses
// it with the typed unsupported error.
func (s *suite) attestation(t *testing.T) {
	attester, implements := s.kp.(types.AttestingKeyProvider)
	if !implements {
		if s.caps.Attestation {
			t.Fatalf("conformance: Attestation is claimed but %T does not implement types.AttestingKeyProvider", s.kp)
		}
		return
	}
	// Each call and the check get a copy of their own: a backend that writes
	// to the slice it is given does not change the nonce the check expects.
	nonce := make([]byte, attestationNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("conformance: attestation nonce: %v", err)
	}

	if !s.caps.Attestation {
		sh, ok := s.anyShape()
		if !ok {
			t.Fatal("conformance: no declared key shape to drive the Attestation denial")
		}
		attrs, _ := s.generate(t, sh, "noattest", backend.KEY_TYPE_SIGNING)
		if _, err := attester.AttestKey(s.ctx(t), attrs, bytes.Clone(nonce)); !IsUnsupported(err) {
			t.Fatalf("conformance: Attestation is denied but AttestKey returned %v, want the typed unsupported error", err)
		}
		return
	}

	// The other keys have no public half a statement can name, or none that
	// signs.
	shapes := append(s.asymmetricShapes(), s.quantumShapes(s.caps.KeyAlgorithms.MLDSA)...)
	if len(shapes) == 0 {
		t.Fatal("conformance: Attestation is claimed but KeyAlgorithms declares no signing key to attest")
	}

	t.Run("MissingKey", func(t *testing.T) {
		attrs, err := shapes[0].attrs(uniqueCN(t, "attest-missing"), backend.KEY_TYPE_SIGNING)
		if err != nil {
			t.Fatal(err)
		}
		_, err = attester.AttestKey(s.ctx(t), attrs, bytes.Clone(nonce))
		if err == nil {
			t.Fatal("conformance: AttestKey attested a key never created")
		}
		if !errors.Is(err, backend.ErrKeyNotFound) {
			t.Fatalf("conformance: AttestKey of a key never created returned %v, want backend.ErrKeyNotFound", err)
		}
	})

	check := s.checkAttestation
	if check == nil {
		check = CheckAttestationStatement
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			attrs, pub := s.generate(t, sh, "attest", backend.KEY_TYPE_SIGNING)
			statement, err := attester.AttestKey(s.ctx(t), attrs, bytes.Clone(nonce))
			if err != nil {
				t.Fatalf("conformance: AttestKey %s: %v", sh.name, err)
			}
			if err := check(statement, pub, bytes.Clone(nonce)); err != nil {
				t.Fatalf("conformance: AttestKey %s: %v", sh.name, err)
			}
		})
	}
}

// CheckAttestationStatement is the check the Attestation section makes when
// Target.CheckAttestation is nil. The statement must be an
// *attestation.AttestationStatement signed by a key other than the attested
// one, over data that holds the nonce and the SubjectPublicKeyInfo of key. It
// does not judge the attesting key's certificate chain: trust in the device
// is the verifier's decision, not the backend's.
//
// A format whose signed data names the key some other way, as a TPM 2.0
// certification names it by digest, needs a Target.CheckAttestation of its
// own.
func CheckAttestationStatement(statement any, key crypto.PublicKey, nonce []byte) error {
	stmt, ok := statement.(*attestation.AttestationStatement)
	if !ok {
		return fmt.Errorf("the statement is a %T, which needs a Target.CheckAttestation", statement)
	}
	if stmt == nil {
		return errors.New("a nil statement and no error")
	}
	if len(stmt.AttestationData) == 0 {
		return errors.New("the statement carries no signed data")
	}
	if !samePublicKey(key, stmt.AttestedKeyPublic) {
		return errors.New("the statement reports a key other than the requested one")
	}
	if samePublicKey(key, stmt.AttestingKeyPublic) {
		return errors.New("the attested key signed its own statement")
	}
	if err := attestation.NewVerifier(nil).VerifySignature(stmt, &attestation.VerifyOptions{}); err != nil {
		return fmt.Errorf("the statement's signature: %w", err)
	}
	if len(nonce) == 0 || !bytes.Contains(stmt.AttestationData, nonce) {
		return errors.New("the signed data does not hold the nonce")
	}
	spki, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return fmt.Errorf("encode the attested public key: %w", err)
	}
	if !bytes.Contains(stmt.AttestationData, spki) {
		return errors.New("the signed data does not hold the attested public key")
	}
	return nil
}

// ecies proves the ECIES capability: for every declared ECDSA curve, what the
// backend encrypts to a public key only the key named decrypts, and only under
// the same additional data and with its first, middle and last byte unaltered.
// Each call gets copies of the plaintext, the additional data and the
// ciphertext, because each is used again. A denying backend either has no ECIES
// methods or refuses each with the typed unsupported error.
func (s *suite) ecies(t *testing.T) {
	encrypter, encrypts := s.kp.(types.ECIESEncrypter)
	decrypter, decrypts := s.kp.(types.ECIESDecrypter)
	plaintext, aad := []byte("conformance ECIES plaintext"), []byte("conformance ECIES aad")

	if !s.caps.ECIES {
		if !encrypts && !decrypts {
			return
		}
		if encrypts {
			recipient, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("conformance: generate an ECIES recipient: %v", err)
			}
			if _, err := encrypter.EncryptECIES(&recipient.PublicKey, plaintext, aad); !IsUnsupported(err) {
				t.Fatalf("conformance: ECIES is denied but EncryptECIES returned %v, want the typed unsupported error", err)
			}
		}
		if decrypts {
			sh, ok := s.anyShape()
			if !ok {
				t.Fatal("conformance: no declared key shape to drive the ECIES denial")
			}
			attrs, _ := s.generate(t, sh, "noecies", backend.KEY_TYPE_ENCRYPTION)
			if _, err := decrypter.DecryptECIES(attrs, plaintext, aad); !IsUnsupported(err) {
				t.Fatalf("conformance: ECIES is denied but DecryptECIES returned %v, want the typed unsupported error", err)
			}
		}
		return
	}
	if !encrypts || !decrypts {
		t.Fatalf("conformance: ECIES is claimed but %T does not implement types.ECIESEncrypter and types.ECIESDecrypter", s.kp)
	}

	driven := false
	for _, sh := range s.asymmetricShapes() {
		attrs, err := sh.attrs("conformance-shape", backend.KEY_TYPE_ENCRYPTION)
		if err != nil {
			t.Fatal(err)
		}
		if attrs.KeyAlgorithm != x509.ECDSA {
			continue
		}
		driven = true
		t.Run(sh.name, func(t *testing.T) {
			attrs, pub := s.generate(t, sh, "ecies", backend.KEY_TYPE_ENCRYPTION)
			other, _ := s.generate(t, sh, "ecies-other", backend.KEY_TYPE_ENCRYPTION)
			ciphertext, err := encrypter.EncryptECIES(pub, bytes.Clone(plaintext), bytes.Clone(aad))
			if err != nil {
				t.Fatalf("conformance: EncryptECIES %s: %v", sh.name, err)
			}
			if len(ciphertext) == 0 || bytes.Contains(ciphertext, plaintext) {
				t.Fatalf("conformance: EncryptECIES %s left the plaintext in the clear or returned nothing", sh.name)
			}
			got, err := decrypter.DecryptECIES(attrs, bytes.Clone(ciphertext), bytes.Clone(aad))
			if err != nil {
				t.Fatalf("conformance: DecryptECIES %s: %v", sh.name, err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Fatalf("conformance: DecryptECIES %s returned other plaintext", sh.name)
			}

			for _, damage := range []struct {
				name string
				at   int
			}{{"first", 0}, {"middle", len(ciphertext) / 2}, {"last", len(ciphertext) - 1}} {
				tampered := bytes.Clone(ciphertext)
				tampered[damage.at] ^= 0x01
				if _, err := decrypter.DecryptECIES(attrs, tampered, bytes.Clone(aad)); err == nil {
					t.Errorf("conformance: DecryptECIES %s accepted a tampered ciphertext: its %s byte was changed", sh.name, damage.name)
				}
			}
			if _, err := decrypter.DecryptECIES(attrs, bytes.Clone(ciphertext), []byte("other aad")); err == nil {
				t.Errorf("conformance: DecryptECIES %s accepted other additional data", sh.name)
			}
			if _, err := decrypter.DecryptECIES(other, bytes.Clone(ciphertext), bytes.Clone(aad)); err == nil {
				t.Errorf("conformance: DecryptECIES %s decrypted under a key the data was not encrypted to", sh.name)
			}
		})
	}
	if !driven {
		t.Fatal("conformance: ECIES is claimed but KeyAlgorithms declares no ECDSA curve")
	}
}
