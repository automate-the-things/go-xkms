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
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ErrInvalidKey is returned for a key whose parameters cannot be rated:
// an RSA modulus or AES key size out of range, an ECDSA key with no
// known curve.
var ErrInvalidKey = errors.New("cryptoagility: invalid key parameters")

// minRSAModulus is the smallest RSA modulus go-xkms accepts; a name that
// uses RSA, with no key to say otherwise, is rated at it.
const minRSAModulus = 2048

// Key is the key a call uses (contract §4, "filtered by the key's own
// algorithm"): the names it can be used with and its own parameters, so
// a policy limits the key actually used and not only the name. An
// AES_256_KWP wrap under a 128-bit AES key is as strong as the key.
type Key struct {
	// Names are the names the key can be used with; nil filters no name.
	Names Set
	// Algorithm is the key's algorithm, a key algorithm name of the
	// identifier table (RSA, ECDSA, Ed25519, AES, ML-DSA-*, ML-KEM-*).
	Algorithm Name
	// Bits is the RSA modulus or the AES key size in bits; unused for
	// other algorithms.
	Bits int
	// Curve is the curve of an ECDSA key; unused for other algorithms.
	Curve Name
}

// rsaStrength is NIST SP 800-57 Part 1 Rev. 5 Table 2 for RSA (IFC):
// the strength of the largest row the modulus reaches.
var rsaStrength = []struct{ modulus, bits int }{
	{15360, 256}, {7680, 192}, {3072, 128}, {2048, 112},
}

// Strength returns the security strength of the key in bits: an RSA key
// by its modulus (SP 800-57 Table 2), an AES key by its size, an ECDSA
// key by its curve, and Ed25519 and the post-quantum algorithms by the
// identifier table. A nil key has no strength to give and returns an
// error.
func (k *Key) Strength() (int, error) {
	if k == nil {
		return 0, fmt.Errorf("%w: no key", ErrInvalidKey)
	}
	switch k.Algorithm {
	case Name(types.AlgorithmRSA):
		for _, row := range rsaStrength {
			if k.Bits >= row.modulus {
				return row.bits, nil
			}
		}
		return 0, fmt.Errorf("%w: RSA modulus %d below %d", ErrInvalidKey, k.Bits, minRSAModulus)
	case Name(types.AlgorithmAES):
		switch k.Bits {
		case 128, 192, 256:
			return k.Bits, nil
		}
		return 0, fmt.Errorf("%w: AES key size %d", ErrInvalidKey, k.Bits)
	case Name(types.AlgorithmECDSA):
		bits, ok := strengthTable[KindCurve][k.Curve]
		if !ok || k.Curve == Name(types.CurveX25519) || k.Curve == Name(types.CurveEd25519) {
			return 0, fmt.Errorf("%w: ECDSA curve %q", ErrInvalidKey, string(k.Curve))
		}
		return bits, nil
	}
	if bits, ok := strengthTable[KindKeyAlgorithm][k.Algorithm]; ok {
		return bits, nil
	}
	return 0, fmt.Errorf("%w: key algorithm %q", ErrUnknownAlgorithm, string(k.Algorithm))
}

// rsaNames are the names, other than the key algorithm, that use an RSA
// key.
var rsaNames = map[Name]bool{
	Name(types.SigSHA256WithRSAPSS): true,
	Name(types.SigSHA384WithRSAPSS): true,
	Name(types.SigSHA512WithRSAPSS): true,
	Name(types.SigSHA256WithRSA):    true,
	Name(types.SigSHA384WithRSA):    true,
	Name(types.SigSHA512WithRSA):    true,
	Name(types.WrapRSAOAEPSHA256):   true,
	Name(types.WrapRSAOAEPSHA384):   true,
	Name(types.WrapRSAOAEPSHA512):   true,
	Name(types.WrapRSAAESKWSHA256):  true,
	Name(types.AlgorithmRSA):        true,
}

// usesRSA reports whether a name of the kind uses an RSA key: the RSA key
// algorithm, an RSA signature (or a hybrid pair with one) or an RSA wrap.
func usesRSA(kind Kind, name Name) bool {
	if kind == KindSignature && strings.Contains(string(name), hybridSeparator) {
		h, err := ParseHybrid(string(name))
		return err == nil && rsaNames[h.Classical]
	}
	switch kind {
	case KindKeyAlgorithm, KindSignature, KindKeyWrap:
		return rsaNames[name]
	}
	return false
}

// hashOutputs gives the output size in bits of each hash, and of each
// name built on one: a signature by its digest (Ed25519 by SHA-512, RFC
// 8032), a wrap by its OAEP or KDF hash. ML-DSA, AES wraps and AEADs name
// no hash and are not limited by a minimum hash output.
var hashOutputs = map[Kind]map[Name]int{
	KindHash: {
		Name(types.HashSHA256):   256,
		Name(types.HashSHA384):   384,
		Name(types.HashSHA512):   512,
		Name(types.HashSHA3_256): 256,
		Name(types.HashSHA3_384): 384,
		Name(types.HashSHA3_512): 512,
	},
	KindSignature: {
		Name(types.SigECDSAWithSHA256):  256,
		Name(types.SigECDSAWithSHA384):  384,
		Name(types.SigECDSAWithSHA512):  512,
		Name(types.SigEd25519):          512,
		Name(types.SigSHA256WithRSAPSS): 256,
		Name(types.SigSHA384WithRSAPSS): 384,
		Name(types.SigSHA512WithRSAPSS): 512,
		Name(types.SigSHA256WithRSA):    256,
		Name(types.SigSHA384WithRSA):    384,
		Name(types.SigSHA512WithRSA):    512,
	},
	KindKeyWrap: {
		Name(types.WrapRSAOAEPSHA256):  256,
		Name(types.WrapRSAOAEPSHA384):  384,
		Name(types.WrapRSAOAEPSHA512):  512,
		Name(types.WrapRSAAESKWSHA256): 256,
	},
}

// HashOutput returns the output size in bits of the hash a name of the
// kind uses, and false for a name that uses none: a suite by its KDF
// hash, a hybrid signature pair by the smaller of its halves that name
// one.
func HashOutput(kind Kind, name Name) (int, bool) {
	switch {
	case kind == KindSuite:
		suite, err := ParseSuite(string(name))
		if err != nil {
			return 0, false
		}
		bits, ok := hashOutputs[KindHash][Name(suite.KDF)]
		return bits, ok
	case kind == KindSignature && strings.Contains(string(name), hybridSeparator):
		h, err := ParseHybrid(string(name))
		if err != nil {
			return 0, false
		}
		c, cok := hashOutputs[KindSignature][h.Classical]
		p, pok := hashOutputs[KindSignature][h.PostQuantum]
		switch {
		case cok && pok:
			return min(c, p), true
		case cok:
			return c, true
		case pok:
			return p, true
		}
		return 0, false
	}
	bits, ok := hashOutputs[kind][name]
	return bits, ok
}
