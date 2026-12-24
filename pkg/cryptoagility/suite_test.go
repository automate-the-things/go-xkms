// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package cryptoagility

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func refused(err error) bool {
	return errors.Is(err, ErrMalformedName) || errors.Is(err, ErrUnknownAlgorithm)
}

func TestSuite_ParsePrintRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kem    Name
		pqKEM  Name
		kdf    types.HashName
		aead   types.AEADAlgorithm
		class  Class
		hybrid bool
	}{
		{"DHKEM-P-256/HKDF-SHA-256/AES-256-GCM", "DHKEM-P-256", "", types.HashSHA256, types.AEADAES256GCM, ClassClassical, false},
		{"DHKEM-X25519/HKDF-SHA-256/ChaCha20-Poly1305", "DHKEM-X25519", "", types.HashSHA256, types.AEADChaCha20Poly1305, ClassClassical, false},
		{"DHKEM-P-521/HKDF-SHA-512/AES-128-GCM", "DHKEM-P-521", "", types.HashSHA512, types.AEADAES128GCM, ClassClassical, false},
		{"ML-KEM-1024/HKDF-SHA-384/AES-256-GCM", "ML-KEM-1024", "", types.HashSHA384, types.AEADAES256GCM, ClassPostQuantum, false},
		{"DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM", "DHKEM-P-256", "ML-KEM-768", types.HashSHA256, types.AEADAES256GCM, ClassHybrid, true},
		{"DHKEM-P-384+ML-KEM-1024/HKDF-SHA3-384/AES-256-GCM", "DHKEM-P-384", "ML-KEM-1024", types.HashSHA3_384, types.AEADAES256GCM, ClassHybrid, true},
	} {
		s, err := ParseSuite(tc.name)
		if err != nil {
			t.Errorf("ParseSuite(%q): %v", tc.name, err)
			continue
		}
		if s.KEM != tc.kem || s.PostQuantumKEM != tc.pqKEM || s.KDF != tc.kdf || s.AEAD != tc.aead {
			t.Errorf("ParseSuite(%q) = %+v", tc.name, s)
		}
		if s.Class() != tc.class || s.Hybrid() != tc.hybrid {
			t.Errorf("ParseSuite(%q) class %s hybrid %v, want %s %v", tc.name, s.Class(), s.Hybrid(), tc.class, tc.hybrid)
		}
		if s.String() != tc.name || s.Name() != Name(tc.name) {
			t.Errorf("print %q, want %q", s.String(), tc.name)
		}
		if n, err := ParseName(KindSuite, tc.name); err != nil || n != Name(tc.name) {
			t.Errorf("ParseName(suite, %q) = %q, %v", tc.name, n, err)
		}
	}
}

func TestSuite_MalformedRefused(t *testing.T) {
	for _, name := range []string{
		"",
		"DHKEM-P-256",
		"DHKEM-P-256/HKDF-SHA-256",
		"DHKEM-P-256/HKDF-SHA-256/AES-256-GCM/AES-256-GCM",
		"/HKDF-SHA-256/AES-256-GCM",
		"DHKEM-P-256//AES-256-GCM",
		"DHKEM-P-256/HKDF-SHA-256/",
		"DHKEM-P-256 /HKDF-SHA-256/AES-256-GCM",
		"dhkem-p-256/HKDF-SHA-256/AES-256-GCM",
		"DHKEM-p-256/HKDF-SHA-256/AES-256-GCM",
		"DHKEM-P-256/hkdf-sha-256/AES-256-GCM",
		"DHKEM-P-256/HKDF-SHA-256/aes-256-gcm",
		"DHKEM-/HKDF-SHA-256/AES-256-GCM",
		"DHKEM-Ed25519/HKDF-SHA-256/AES-256-GCM",
		"DHKEM-secp256k1/HKDF-SHA-256/AES-256-GCM",
		"DHKEM-P-256/HKDF-MD5/AES-256-GCM",
		"DHKEM-P-256/HKDF-/AES-256-GCM",
		"DHKEM-P-256/SHA-256/AES-256-GCM",
		"DHKEM-P-256/HKDF-SHA-256/AES_GCM",
		"ML-KEM-640/HKDF-SHA-256/AES-256-GCM",
		"ML-DSA-65/HKDF-SHA-256/AES-256-GCM",
		"ML-KEM-768+DHKEM-P-256/HKDF-SHA-256/AES-256-GCM",
		"DHKEM-P-256+DHKEM-P-384/HKDF-SHA-256/AES-256-GCM",
		"ML-KEM-768+ML-KEM-1024/HKDF-SHA-256/AES-256-GCM",
		"DHKEM-P-256+ML-KEM-768+ML-KEM-1024/HKDF-SHA-256/AES-256-GCM",
		"DHKEM-P-256+/HKDF-SHA-256/AES-256-GCM",
		"+ML-KEM-768/HKDF-SHA-256/AES-256-GCM",
	} {
		if _, err := ParseSuite(name); !refused(err) {
			t.Errorf("ParseSuite(%q) err = %v, want refusal", name, err)
		}
		if _, err := ParseName(KindSuite, name); !refused(err) {
			t.Errorf("ParseName(suite, %q) err = %v, want refusal", name, err)
		}
	}
}

func TestHybrid_ParsePrintRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name      string
		classical Name
		pq        Name
	}{
		{"ECDSA-SHA384+ML-DSA-65", Name(types.SigECDSAWithSHA384), Name(types.QuantumAlgorithmMLDSA65)},
		{"Ed25519+ML-DSA-44", Name(types.SigEd25519), Name(types.QuantumAlgorithmMLDSA44)},
		{"SHA512-RSA-PSS+ML-DSA-87", Name(types.SigSHA512WithRSAPSS), Name(types.QuantumAlgorithmMLDSA87)},
	} {
		h, err := ParseHybrid(tc.name)
		if err != nil {
			t.Errorf("ParseHybrid(%q): %v", tc.name, err)
			continue
		}
		if h.Classical != tc.classical || h.PostQuantum != tc.pq {
			t.Errorf("ParseHybrid(%q) = %+v", tc.name, h)
		}
		if h.String() != tc.name || h.Name() != Name(tc.name) {
			t.Errorf("print %q, want %q", h.String(), tc.name)
		}
		if n, err := ParseName(KindSignature, tc.name); err != nil || n != Name(tc.name) {
			t.Errorf("ParseName(signature, %q) = %q, %v", tc.name, n, err)
		}
	}
}

func TestHybrid_MalformedRefused(t *testing.T) {
	for _, name := range []string{
		"",
		"+",
		"ECDSA-SHA384",
		"ECDSA-SHA384+",
		"+ML-DSA-65",
		"ML-DSA-65+ECDSA-SHA384",
		"ECDSA-SHA384+ECDSA-SHA256",
		"ML-DSA-65+ML-DSA-87",
		"ECDSA-SHA384+ML-DSA-65+ML-DSA-87",
		"ECDSA-SHA1+ML-DSA-65",
		"ecdsa-sha384+ML-DSA-65",
		"ECDSA-SHA384+ml-dsa-65",
		"ECDSA-SHA384 + ML-DSA-65",
		"ECDSA-SHA384+ML-KEM-768",
	} {
		if _, err := ParseHybrid(name); !refused(err) {
			t.Errorf("ParseHybrid(%q) err = %v, want refusal", name, err)
		}
	}
	for _, name := range []string{"ML-DSA-65+ECDSA-SHA384", "ECDSA-SHA384+", "ECDSA-SHA1", "ecdsa-sha384"} {
		if _, err := ParseName(KindSignature, name); !refused(err) {
			t.Errorf("ParseName(signature, %q) err = %v, want refusal", name, err)
		}
	}
}

func TestParseName_SingleNames(t *testing.T) {
	if n, err := ParseName(KindHash, string(types.HashSHA384)); err != nil || n != Name(types.HashSHA384) {
		t.Errorf("ParseName(hash, SHA-384) = %q, %v", n, err)
	}
	if n, err := ParseName(KindSignature, string(types.QuantumAlgorithmMLDSA65)); err != nil || n != Name(types.QuantumAlgorithmMLDSA65) {
		t.Errorf("ParseName(signature, ML-DSA-65) = %q, %v", n, err)
	}
	for _, tc := range []struct {
		kind Kind
		name string
	}{
		{KindHash, "sha-384"},
		{KindAEAD, "ECDSA-SHA384+ML-DSA-65"},
		{KindKeyAlgorithm, "RSA+ML-DSA-65"},
		{KindCurve, "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"},
	} {
		if _, err := ParseName(tc.kind, tc.name); !refused(err) {
			t.Errorf("ParseName(%s, %q) err = %v, want refusal", tc.kind, tc.name, err)
		}
	}
}
