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

// strengthTable gives each name of the identifier table its security
// strength in bits (contract §4 "minimum strength"), from NIST SP 800-57
// Part 1 Rev. 5 §5.6.1 (Tables 2 and 3) and the security categories of
// FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA): category 1 and 2 are 128 bits,
// 3 is 192, 5 is 256.
//
// A name that leaves a size open is given the strength of the smallest
// size go-xkms accepts for it: RSA at a 2048-bit modulus (112), ECDSA keys
// on P-224 (112), AES keys and AES_KWP at 128 bits. A call with a key is
// bounded by the key's own strength (Key.Strength in Allowed): a name's
// rating is never taken for the key's. An ECDSA
// signature name is rated at the curve its hash pairs with (FIPS 186-5:
// SHA-256 with P-256, SHA-384 with P-384, SHA-512 with P-521). A hash is
// rated by its collision resistance.
var strengthTable = map[Kind]map[Name]int{
	KindKeyAlgorithm: {
		Name(types.AlgorithmRSA):              112,
		Name(types.AlgorithmECDSA):            112,
		Name(types.AlgorithmEd25519):          128,
		Name(types.AlgorithmAES):              128,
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
		Name(types.SigSHA256WithRSAPSS):     112,
		Name(types.SigSHA384WithRSAPSS):     112,
		Name(types.SigSHA512WithRSAPSS):     112,
		Name(types.SigSHA256WithRSA):        112,
		Name(types.SigSHA384WithRSA):        112,
		Name(types.SigSHA512WithRSA):        112,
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
		Name(types.WrapRSAOAEPSHA256):  112,
		Name(types.WrapRSAOAEPSHA384):  112,
		Name(types.WrapRSAOAEPSHA512):  112,
		Name(types.WrapRSAAESKWSHA256): 112,
		Name(types.WrapAESKWP):         128,
		Name(types.WrapAES256KWP):      256,
		Name(types.WrapAESGCM):         128,
	},
	// A LUKS2 cipher is rated at the largest key go-luks2 formats it
	// with: AES-XTS splits a 512-bit key into two AES-256 halves (a
	// 256-bit key into two AES-128 halves). A key size is rated as an XTS
	// key, the smaller reading of the two ciphers, so a volume is as
	// strong as the weaker of its cipher and key size ratings, and
	// discovery pairs the cipher default with a key size that reaches
	// the cipher's minimum. A keyslot KDF does not bound the volume key (the
	// passphrase does; SP 800-57 Table 3 rates KDFs at 256 or more), and
	// integrity "none" protects nothing. An HMAC integrity mode is rated as
	// the ocicrypt cipher's HMAC-SHA256 is, at 256 bits or more by its key
	// and output (SP 800-57 Table 3), and "aead" as the AES-256-GCM it is.
	KindLUKS2Cipher: {
		"aes-xts-plain64":      256,
		"aes-cbc-essiv:sha256": 256,
		"aes-gcm-random":       256,
	},
	KindLUKS2KeySize: {
		"256": 128,
		"512": 256,
	},
	KindLUKS2KDF: {
		"argon2id": 256,
		"argon2i":  256,
		"pbkdf2":   256,
	},
	KindLUKS2Integrity: {
		"none":         0,
		"hmac(sha256)": 256,
		"hmac(sha512)": 256,
		"aead":         256,
	},
	// The ocicrypt default is AES-256-CTR with HMAC-SHA256: a 256-bit
	// AES key and a 256-bit HMAC output.
	KindOCICryptCipher: {
		ocicryptDefaultCipher: 256,
	},
	// Both exchanges must be broken: the pair is as strong as the stronger
	// one, and P-384 and ML-KEM-768 are both rated at 192 bits.
	kindKeyExchangePair: {
		p384MLKEM768Pair: 192,
	},
	// A hybrid group is rated by its stronger half, as a hybrid KEM is
	// (Strength).
	KindKeyExchangeGroup: {
		groupX25519MLKEM768:     192,
		groupSecP256r1MLKEM768:  192,
		groupSecP384r1MLKEM1024: 256,
		groupMLKEM1024:          256,
		Name(types.CurveX25519): 128,
		Name(types.CurveP256):   128,
		Name(types.CurveP384):   192,
		Name(types.CurveP521):   256,
	},
}

// Strength returns the security strength in bits of a name of a kind.
//
// A suite is as strong as the weaker of its KEM and its AEAD; its KDF
// gives at least 256 bits for every hash of the table (SP 800-57 Table 3,
// HMAC and KDFs) and does not bound it. A DHKEM is rated by its curve; a
// hybrid KEM or hybrid signature pair by its stronger half, since both
// halves must be broken.
func Strength(kind Kind, name Name) (int, error) {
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
		return max(strengthTable[KindSignature][h.Classical], strengthTable[KindSignature][h.PostQuantum]), nil
	}
	if bits, ok := strengthTable[kind][name]; ok {
		return bits, nil
	}
	return 0, fmt.Errorf("%w: %s %q", ErrUnknownAlgorithm, kind, string(name))
}

// strengthOfKEM rates a KEM ParseSuite accepted: DHKEM by its curve,
// ML-KEM by its table entry.
func strengthOfKEM(kem Name) int {
	if curve, ok := strings.CutPrefix(string(kem), dhkemPrefix); ok {
		return strengthTable[KindCurve][Name(curve)]
	}
	return strengthTable[KindKeyAlgorithm][kem]
}

// hashOutputTable gives the hash output in bits of each name that names a
// hash: a hash, a signature over a digest, an RSA key wrap with its OAEP
// hash. A name absent from it names no hash.
var hashOutputTable = map[Kind]map[Name]int{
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
	// The ocicrypt default authenticates with HMAC-SHA256.
	KindOCICryptCipher: {
		ocicryptDefaultCipher: 256,
	},
	// aes-cbc-essiv:sha256 derives its IVs with SHA-256 (ESSIV).
	KindLUKS2Cipher: {
		"aes-cbc-essiv:sha256": 256,
	},
	KindLUKS2Integrity: {
		"hmac(sha256)": 256,
		"hmac(sha512)": 512,
	},
}

// HashOutput returns the output in bits of the hash a name of a kind names
// (contract §4, "minimum hash output"), and false for a name that names no
// hash. A suite names its KDF's hash; a hybrid signature pair the hash of
// its classical half.
func HashOutput(kind Kind, name Name) (int, bool) {
	switch {
	case kind == KindSuite:
		suite, err := ParseSuite(string(name))
		if err != nil {
			return 0, false
		}
		bits, ok := hashOutputTable[KindHash][Name(suite.KDF)]
		return bits, ok
	case kind == KindSignature && strings.Contains(string(name), hybridSeparator):
		h, err := ParseHybrid(string(name))
		if err != nil {
			return 0, false
		}
		bits, ok := hashOutputTable[KindSignature][h.Classical]
		return bits, ok
	}
	bits, ok := hashOutputTable[kind][name]
	return bits, ok
}
