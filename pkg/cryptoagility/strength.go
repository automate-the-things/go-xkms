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
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// strengthTable gives each name of the identifier table the security
// strength in bits its own parameters allow (contract §4 "minimum
// strength"), from NIST SP 800-57 Part 1 Rev. 5 §5.6.1 (Tables 2 and 3)
// and the security categories of FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA):
// category 1 and 2 are 128 bits, 3 is 192, 5 is 256.
//
// A name that leaves a key size open (sizeOf) is rated here at the most
// its fixed parameters allow, and bounded by its key in StrengthWith: an
// ECDSA or RSA signature by its hash's collision resistance and then by
// the key's curve or modulus; an RSA wrap, an RSA, ECDSA or AES key and an
// AES wrap by the key alone. A hash is rated by its collision resistance.
var strengthTable = map[Kind]map[Name]int{
	KindKeyAlgorithm: {
		Name(types.AlgorithmRSA):              256,
		Name(types.AlgorithmECDSA):            256,
		Name(types.AlgorithmEd25519):          128,
		Name(types.AlgorithmAES):              256,
		Name(types.QuantumAlgorithmMLDSA44):   128,
		Name(types.QuantumAlgorithmMLDSA65):   192,
		Name(types.QuantumAlgorithmMLDSA87):   256,
		Name(types.QuantumAlgorithmMLKEM512):  128,
		Name(types.QuantumAlgorithmMLKEM768):  192,
		Name(types.QuantumAlgorithmMLKEM1024): 256,
	},
	KindCurve: {
		Name(types.CurveP224):      112,
		Name(types.CurveP256):      128,
		Name(types.CurveP384):      192,
		Name(types.CurveP521):      256,
		Name(types.CurveX25519):    128,
		Name(types.CurveEd25519):   128,
		Name(types.CurveSecp256k1): 128,
	},
	KindHash: {
		Name(types.HashSHA256):   128,
		Name(types.HashSHA384):   192,
		Name(types.HashSHA512):   256,
		Name(types.HashSHA3_256): 128,
		Name(types.HashSHA3_384): 192,
		Name(types.HashSHA3_512): 256,
	},
	KindSignature: {
		Name(types.SigECDSAWithSHA256):      128,
		Name(types.SigECDSAWithSHA384):      192,
		Name(types.SigECDSAWithSHA512):      256,
		Name(types.SigEd25519):              128,
		Name(types.SigSHA256WithRSAPSS):     128,
		Name(types.SigSHA384WithRSAPSS):     192,
		Name(types.SigSHA512WithRSAPSS):     256,
		Name(types.SigSHA256WithRSA):        128,
		Name(types.SigSHA384WithRSA):        192,
		Name(types.SigSHA512WithRSA):        256,
		Name(types.QuantumAlgorithmMLDSA44): 128,
		Name(types.QuantumAlgorithmMLDSA65): 192,
		Name(types.QuantumAlgorithmMLDSA87): 256,
	},
	KindAEAD: {
		Name(types.AEADAES128GCM):         128,
		Name(types.AEADAES192GCM):         192,
		Name(types.AEADAES256GCM):         256,
		Name(types.AEADChaCha20Poly1305):  256,
		Name(types.AEADXChaCha20Poly1305): 256,
	},
	KindKeyWrap: {
		Name(types.WrapRSAOAEPSHA256):  256,
		Name(types.WrapRSAOAEPSHA384):  256,
		Name(types.WrapRSAOAEPSHA512):  256,
		Name(types.WrapRSAAESKWSHA256): 256,
		Name(types.WrapAESKWP):         256,
		Name(types.WrapAES256KWP):      256,
		Name(types.WrapAESGCM):         256,
	},
}

// sizeParam is the key size a name leaves open.
type sizeParam int

const (
	// sizeFixed: the name fixes every size.
	sizeFixed sizeParam = iota
	// sizeCurve: the key's elliptic curve (ECDSA).
	sizeCurve
	// sizeModulus: the key's RSA modulus.
	sizeModulus
	// sizeAES: the key's AES key size.
	sizeAES
)

// sizeOf lists the names that leave a key size open; every other name
// is sizeFixed.
var sizeOf = map[Kind]map[Name]sizeParam{
	KindKeyAlgorithm: {
		Name(types.AlgorithmRSA):   sizeModulus,
		Name(types.AlgorithmECDSA): sizeCurve,
		Name(types.AlgorithmAES):   sizeAES,
	},
	KindSignature: {
		Name(types.SigECDSAWithSHA256):  sizeCurve,
		Name(types.SigECDSAWithSHA384):  sizeCurve,
		Name(types.SigECDSAWithSHA512):  sizeCurve,
		Name(types.SigSHA256WithRSAPSS): sizeModulus,
		Name(types.SigSHA384WithRSAPSS): sizeModulus,
		Name(types.SigSHA512WithRSAPSS): sizeModulus,
		Name(types.SigSHA256WithRSA):    sizeModulus,
		Name(types.SigSHA384WithRSA):    sizeModulus,
		Name(types.SigSHA512WithRSA):    sizeModulus,
	},
	KindKeyWrap: {
		Name(types.WrapRSAOAEPSHA256):  sizeModulus,
		Name(types.WrapRSAOAEPSHA384):  sizeModulus,
		Name(types.WrapRSAOAEPSHA512):  sizeModulus,
		Name(types.WrapRSAAESKWSHA256): sizeModulus,
		Name(types.WrapAESKWP):         sizeAES,
		Name(types.WrapAESGCM):         sizeAES,
	},
}

// Smallest key sizes go-xkms accepts for a name that leaves the size open:
// what a name is rated at when the call names no key, or a key of unknown
// size. P-224 is accepted with SHA-256 by DSSE (pkg/image).
const (
	smallestCurve   = Name(types.CurveP224)
	smallestModulus = 2048
	smallestAES     = 128
)

// hashOf gives the hash a name carries, for the minimum hash output of
// contract §4. Ed25519 hashes with SHA-512 (RFC 8032). A name without a
// hash of its own (ML-DSA, an AEAD, an AES wrap, a key algorithm, a
// curve) is absent.
var hashOf = map[Kind]map[Name]types.HashName{
	KindSignature: {
		Name(types.SigECDSAWithSHA256):  types.HashSHA256,
		Name(types.SigECDSAWithSHA384):  types.HashSHA384,
		Name(types.SigECDSAWithSHA512):  types.HashSHA512,
		Name(types.SigEd25519):          types.HashSHA512,
		Name(types.SigSHA256WithRSAPSS): types.HashSHA256,
		Name(types.SigSHA384WithRSAPSS): types.HashSHA384,
		Name(types.SigSHA512WithRSAPSS): types.HashSHA512,
		Name(types.SigSHA256WithRSA):    types.HashSHA256,
		Name(types.SigSHA384WithRSA):    types.HashSHA384,
		Name(types.SigSHA512WithRSA):    types.HashSHA512,
	},
	KindKeyWrap: {
		Name(types.WrapRSAOAEPSHA256):  types.HashSHA256,
		Name(types.WrapRSAOAEPSHA384):  types.HashSHA384,
		Name(types.WrapRSAOAEPSHA512):  types.HashSHA512,
		Name(types.WrapRSAAESKWSHA256): types.HashSHA256,
	},
}

// hashOutput is the output length in bits of each hash of the table.
var hashOutput = map[Name]int{
	Name(types.HashSHA256):   256,
	Name(types.HashSHA384):   384,
	Name(types.HashSHA512):   512,
	Name(types.HashSHA3_256): 256,
	Name(types.HashSHA3_384): 384,
	Name(types.HashSHA3_512): 512,
}

// Key describes the key of a call for Allowed (contract §4: "filtered by
// the key's own algorithm"): the key a call uses, or the key it is about
// to create. A zero size is the smallest go-xkms accepts.
type Key struct {
	// Names are the names the key can be used with; nil limits no name.
	Names Set
	// Curve is the curve of an elliptic-curve key; empty for another key.
	Curve Name
	// Bits is the size of an RSA modulus or an AES key, in bits.
	Bits int
}

// Strength returns the security strength in bits of a name of a kind when
// the call names no key: a name that leaves a key size open is rated at
// the smallest size go-xkms accepts for it (StrengthWith).
func Strength(kind Kind, name Name) (int, error) {
	return StrengthWith(kind, name, nil)
}

// StrengthWith returns the security strength in bits of a name of a kind
// used with a key. A name that leaves a key size open is bounded by the
// key's curve, modulus or AES key size, and by the smallest size go-xkms
// accepts when key is nil or does not give the size, so an ECDSA-SHA256
// signature by a P-224 key rates 112 bits, not the 128 of P-256.
//
// A suite is as strong as the weaker of its KEM and its AEAD; its KDF
// gives at least 256 bits for every hash of the table (SP 800-57 Table 3,
// HMAC and KDFs) and does not bound it. A DHKEM is rated by its curve; a
// hybrid KEM or hybrid signature pair by its stronger half, since both
// halves must be broken; the key bounds a hybrid signature's classical
// half.
func StrengthWith(kind Kind, name Name, key *Key) (int, error) {
	switch {
	case kind == KindSuite:
		suite, err := ParseSuite(string(name))
		if err != nil {
			return 0, err
		}
		kem := strengthOfKEM(suite.KEM)
		if suite.PostQuantumKEM != "" {
			kem = max(kem, strengthTable[KindKeyAlgorithm][suite.PostQuantumKEM])
		}
		return min(kem, strengthTable[KindAEAD][Name(suite.AEAD)]), nil
	case kind == KindSignature && strings.Contains(string(name), hybridSeparator):
		h, err := ParseHybrid(string(name))
		if err != nil {
			return 0, err
		}
		classical, err := StrengthWith(KindSignature, h.Classical, key)
		if err != nil {
			return 0, err
		}
		return max(classical, strengthTable[KindSignature][h.PostQuantum]), nil
	}
	bits, ok := strengthTable[kind][name]
	if !ok {
		return 0, fmt.Errorf("%w: %s %q", ErrUnknownAlgorithm, kind, string(name))
	}
	keyBits, err := keyStrength(sizeOf[kind][name], key)
	if err != nil {
		return 0, fmt.Errorf("%s %q: %w", kind, string(name), err)
	}
	return min(bits, keyBits), nil
}

// keyStrength rates the key size a name leaves open; a fixed name is not
// bounded by its key.
func keyStrength(param sizeParam, key *Key) (int, error) {
	switch param {
	case sizeCurve:
		curve := smallestCurve
		if key != nil && key.Curve != "" {
			curve = key.Curve
		}
		bits, ok := strengthTable[KindCurve][curve]
		if !ok {
			return 0, fmt.Errorf("%w: %s %q", ErrUnknownAlgorithm, KindCurve, string(curve))
		}
		return bits, nil
	case sizeModulus:
		return modulusStrength(keyModulus(key)), nil
	case sizeAES:
		bits := smallestAES
		if key != nil && key.Bits != 0 {
			bits = key.Bits
		}
		if bits != 128 && bits != 192 && bits != 256 {
			return 0, fmt.Errorf("%w: AES key of %d bits", ErrUnknownAlgorithm, bits)
		}
		return bits, nil
	}
	return 256, nil
}

// keyModulus is the key's RSA modulus, the smallest accepted when the key
// does not give it.
func keyModulus(key *Key) int {
	if key != nil && key.Bits != 0 {
		return key.Bits
	}
	return smallestModulus
}

// modulusStrength rates an RSA modulus (SP 800-57 Part 1 Rev. 5, Table 2).
func modulusStrength(bits int) int {
	switch {
	case bits >= 15360:
		return 256
	case bits >= 7680:
		return 192
	case bits >= 3072:
		return 128
	case bits >= 2048:
		return 112
	case bits >= 1024:
		return 80
	}
	return 0
}

// RSAModulus returns the RSA modulus in bits a name of a kind is used
// with: the key's, or the smallest go-xkms accepts when key is nil or does
// not give it. ok is false for a name that uses no RSA key. A hybrid
// signature reports its classical half.
func RSAModulus(kind Kind, name Name, key *Key) (bits int, ok bool) {
	if kind == KindSignature && strings.Contains(string(name), hybridSeparator) {
		h, err := ParseHybrid(string(name))
		if err != nil {
			return 0, false
		}
		name = h.Classical
	}
	if sizeOf[kind][name] != sizeModulus {
		return 0, false
	}
	return keyModulus(key), true
}

// HashOutput returns the output length in bits of the hash a name of a
// kind carries: a hash itself, the hash of a signature or RSA wrap, the
// KDF hash of a suite, the classical half's hash of a hybrid signature.
// ok is false for a name without a hash of its own.
func HashOutput(kind Kind, name Name) (bits int, ok bool) {
	switch {
	case kind == KindHash:
		bits, ok = hashOutput[name]
		return bits, ok
	case kind == KindSuite:
		suite, err := ParseSuite(string(name))
		if err != nil {
			return 0, false
		}
		bits, ok = hashOutput[Name(suite.KDF)]
		return bits, ok
	case kind == KindSignature && strings.Contains(string(name), hybridSeparator):
		h, err := ParseHybrid(string(name))
		if err != nil {
			return 0, false
		}
		name = h.Classical
	}
	hash, ok := hashOf[kind][name]
	if !ok {
		return 0, false
	}
	bits, ok = hashOutput[Name(hash)]
	return bits, ok
}

// strengthOfKEM rates a KEM ParseSuite accepted: DHKEM by its curve,
// ML-KEM by its table entry.
func strengthOfKEM(kem Name) int {
	if curve, ok := strings.CutPrefix(string(kem), dhkemPrefix); ok {
		return strengthTable[KindCurve][Name(curve)]
	}
	return strengthTable[KindKeyAlgorithm][kem]
}
