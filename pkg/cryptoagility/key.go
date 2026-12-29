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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ErrInvalidKey is returned for a key whose parameters cannot be rated:
// an RSA modulus or AES key size out of range, an ECDSA key with no
// known curve.
var ErrInvalidKey = errors.New("cryptoagility: invalid key parameters")

// minRSAModulus is the smallest RSA modulus go-xkms accepts; a smaller
// RSA key cannot be rated.
const minRSAModulus = 2048

// Key is the key a call uses (contract §4, "filtered by the key's own
// algorithm"): the names it can be used with and its own parameters, so
// a policy limits the key actually used and not only the name. An
// AES_256_KWP wrap under a 128-bit AES key is as strong as the key.
type Key struct {
	// Names are the names the key can be used with; nil filters no name.
	Names Set
	// Algorithm is the key's algorithm, a key algorithm name of the
	// identifier table (RSA, ECDSA, Ed25519, AES, ML-DSA-*, ML-KEM-*), or
	// for a ChaCha20 key the AEAD it runs (ChaCha20-Poly1305,
	// XChaCha20-Poly1305), which no key algorithm name covers.
	Algorithm Name
	// Bits is the RSA modulus or the AES or ChaCha20 key size in bits;
	// unused for other algorithms.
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
	case Name(types.AEADChaCha20Poly1305), Name(types.AEADXChaCha20Poly1305):
		if k.Bits != chachaKeyBits {
			return 0, fmt.Errorf("%w: %s key size %d", ErrInvalidKey, string(k.Algorithm), k.Bits)
		}
		return strengthTable[KindAEAD][k.Algorithm], nil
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

// strengthFor rates the key for the use, as Allowed and Choose do before
// anything else: Strength, except that a LUKS2 cipher or key size check
// takes a volume key of the two-key AES-XTS shape, 512 bits split into
// two AES-256 halves, rated at 256 bits (luks2CipherKeyBits), which no
// other AES operation takes. A 256-bit volume key is an AES-256 key for
// aes-cbc-essiv:sha256 and two AES-128 halves for AES-XTS, which
// effectiveStrength reads from the key size.
func (k *Key) strengthFor(use Use) (int, error) {
	if k != nil && k.Algorithm == Name(types.AlgorithmAES) && k.Bits == 2*types.AESKeySize256 &&
		(use == UseLUKS2Cipher || use == UseLUKS2KeySize) {
		return Strength(KindLUKS2KeySize, Name(strconv.Itoa(k.Bits)))
	}
	return k.Strength()
}

// KeyFromPublic returns the Key of a public key, so a policy limits the
// key a call really uses: an RSA key with its modulus, an ECDSA key with
// its curve, an Ed25519 key, an ML-DSA key by its parameter set. Names is
// nil. A key of another type is an error wrapping ErrUnknownAlgorithm, a
// nil one wrapping ErrInvalidKey.
func KeyFromPublic(pub crypto.PublicKey) (*Key, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return nil, fmt.Errorf("%w: no RSA key", ErrInvalidKey)
		}
		return &Key{Algorithm: Name(types.AlgorithmRSA), Bits: k.N.BitLen()}, nil
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return nil, fmt.Errorf("%w: no ECDSA key", ErrInvalidKey)
		}
		return &Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(k.Curve.Params().Name)}, nil
	case ed25519.PublicKey:
		return &Key{Algorithm: Name(types.AlgorithmEd25519)}, nil
	case *mldsa.PublicKey:
		if k == nil {
			return nil, fmt.Errorf("%w: no ML-DSA key", ErrInvalidKey)
		}
		return &Key{Algorithm: Name(k.Parameters().String())}, nil
	case nil:
		return nil, fmt.Errorf("%w: no key", ErrInvalidKey)
	}
	return nil, fmt.Errorf("%w: public key of type %T", ErrUnknownAlgorithm, pub)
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
// aeadAESKeyBits are the AEAD and ocicrypt cipher names that run with an
// AES key, and the key size each needs.
var aeadAESKeyBits = map[Name]int{
	Name(types.AEADAES128GCM): 128,
	Name(types.AEADAES192GCM): 192,
	Name(types.AEADAES256GCM): 256,
	ocicryptDefaultCipher:     256,
}

// wrapAESKeyBits is the AES key size a size-named key wrap requires: an
// AES_256_KWP wrap is made only with a 256-bit key, while AES_KWP keeps
// every supported size.
var wrapAESKeyBits = map[Name]int{
	Name(types.WrapAES128KWP): 128,
	Name(types.WrapAES256KWP): 256,
}

// keyServiceWraps are the key wraps the key service's WrapKeyByID
// performs between two of its keys (pkg/xkms wrapMechanisms, less the
// SHA-1 OAEP it always refuses). A key-service wrap outside them, such as
// RSA_AES_KEY_WRAP_SHA_256, is never usable under a key, so discovery
// does not offer a wrap the service would reject.
var keyServiceWraps = map[Name]bool{
	Name(types.WrapAESKW):         true,
	Name(types.WrapAESKWP):        true,
	Name(types.WrapAES128KWP):     true,
	Name(types.WrapAES256KWP):     true,
	Name(types.WrapAESGCM):        true,
	Name(types.WrapAESCBC):        true,
	Name(types.WrapAESCBCPad):     true,
	Name(types.WrapRSAPKCS1v15):   true,
	Name(types.WrapRSAOAEPSHA256): true,
	Name(types.WrapRSAOAEPSHA384): true,
	Name(types.WrapRSAOAEPSHA512): true,
}

// chachaAEADs are the AEADs a ChaCha20 key runs, each named as the key's
// Algorithm: the software symmetric provider generates a key for one of
// them (types.SymmetricChaCha20Poly1305, SymmetricXChaCha20Poly1305) and
// runs it with that AEAD alone.
var chachaAEADs = map[Name]bool{
	Name(types.AEADChaCha20Poly1305):  true,
	Name(types.AEADXChaCha20Poly1305): true,
}

// chachaKeyBits is the size of every ChaCha20 key.
const chachaKeyBits = 256

// performs reports whether the one mechanism a use's operation runs can
// carry out the name, whether or not the call names a key, so a keyless
// Allowed (the SDK, a tenant policy's check) and a keyed one (discovery)
// agree. A key-service wrap is one WrapKeyByID performs between two of
// its keys (keyServiceWraps). A unit certificate's subject key is one the
// certificate profile certifies and that signs the CSR requesting it
// (certificateSubjectKeys), on a curve the profile accepts
// (certificateSubjectCurves): an ML-KEM key, or an X25519 curve, is never
// a unit certificate key. No other use is limited here; the names of an
// IPsec key exchange are limited where they are parsed (Use.KindOf).
func performs(use Use, kind Kind, name Name) bool {
	switch {
	case use == UseKeyServiceWrap && kind == KindKeyWrap:
		return keyServiceWraps[name]
	case use == UseUnitCertificateKey && kind == KindKeyAlgorithm:
		return certificateSubjectKeys[name]
	case use == UseUnitCertificateCurve && kind == KindCurve:
		return certificateSubjectCurves[name]
	}
	return true
}

// ipsecKeyExchanges are the key exchanges an IKE proposal can name: the
// elliptic-curve groups, the ML-KEM parameter sets and the hybrid pair.
var ipsecKeyExchanges = map[Name]bool{
	Name(types.CurveP256):                 true,
	Name(types.CurveP384):                 true,
	Name(types.CurveP521):                 true,
	Name(types.CurveX25519):               true,
	Name(types.QuantumAlgorithmMLKEM512):  true,
	Name(types.QuantumAlgorithmMLKEM768):  true,
	Name(types.QuantumAlgorithmMLKEM1024): true,
	p384MLKEM768Pair:                      true,
}

// certificateSubjectKeys are the subject key algorithms the unit
// certificate profile certifies (pkg/ca NewX509SVIDProfile: ECDSA, RSA and
// Ed25519); every one of them signs the CSR that requests it.
var certificateSubjectKeys = map[Name]bool{
	Name(types.AlgorithmECDSA):   true,
	Name(types.AlgorithmRSA):     true,
	Name(types.AlgorithmEd25519): true,
}

// certificateSubjectCurves are the subject key curves the unit
// certificate profile certifies (pkg/ca NewX509SVIDProfile: ECDSA on
// P-256, P-384 or P-521, and Ed25519).
var certificateSubjectCurves = map[Name]bool{
	Name(types.CurveP256):    true,
	Name(types.CurveP384):    true,
	Name(types.CurveP521):    true,
	Name(types.CurveEd25519): true,
}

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

// canUse reports whether the key can be used with a name of the kind for
// the use: the name is in Names (nil filters none), and a name that signs
// or wraps with a key (a signature, a key wrap or a suite) does so with
// the key's own algorithm, for every use and not only one whose default
// is the key's algorithm. A name that needs two keys (a hybrid pair of
// signatures or key exchanges, or a hybrid KEM), or a KEM no key algorithm names (X25519), is not usable
// under a single key. An AEAD runs with a symmetric key of its own size:
// an AES-n-GCM name needs an n-bit AES key (the ocicrypt default cipher a
// 256-bit one), and ChaCha20-Poly1305 or XChaCha20-Poly1305 a 256-bit
// ChaCha20 key of that AEAD (chachaAEADs). A key algorithm
// name is usable only under a key of that algorithm, and a curve only
// under a key on it (an ECDSA key's Curve, Ed25519 for an Ed25519 key),
// so a certificate key or curve policy evaluated with a key admits the
// key's own parameters alone. A LUKS2 cipher is usable only under a
// volume key of a size it is formatted with, and a LUKS2 key size only
// under a volume key of that size.
func (k *Key) canUse(use Use, kind Kind, name Name) bool {
	if k.Names != nil && !k.Names.Contains(name) {
		return false
	}
	switch kind {
	case kindKeyExchangePair:
		return false
	case KindKeyAlgorithm:
		return name == k.Algorithm
	case KindCurve:
		if k.Algorithm == Name(types.AlgorithmEd25519) {
			return name == Name(types.CurveEd25519)
		}
		return k.Algorithm == Name(types.AlgorithmECDSA) && k.Curve != "" && name == k.Curve
	case KindLUKS2Cipher:
		return k.Algorithm == Name(types.AlgorithmAES) && slices.Contains(luks2CipherKeyBits[name], k.Bits)
	case KindLUKS2KeySize:
		return k.Algorithm == Name(types.AlgorithmAES) && name == Name(strconv.Itoa(k.Bits))
	case KindAEAD, KindOCICryptCipher:
		if chachaAEADs[k.Algorithm] {
			return kind == KindAEAD && name == k.Algorithm
		}
		bits, ok := aeadAESKeyBits[name]
		return ok && k.Algorithm == Name(types.AlgorithmAES) && k.Bits == bits
	case KindSignature, KindKeyWrap, KindSuite:
		alg, curve, ok := keyAlgorithmOf(kind, name)
		if !ok || alg != k.Algorithm {
			return false
		}
		if bits, sized := wrapAESKeyBits[name]; sized && kind == KindKeyWrap && k.Bits != bits {
			return false
		}
		return curve == "" || curve == k.Curve
	}
	if usesRSA(kind, name) && k.Algorithm != Name(types.AlgorithmRSA) {
		return false
	}
	return true
}

// luks2CipherKeyBits are the volume key sizes go-luks2 formats each LUKS2
// cipher with: AES-XTS with a 256- or 512-bit key, split into two halves,
// aes-cbc-essiv:sha256 and aes-gcm-random with a 256-bit key. The key of an
// HMAC integrity mode is not part of the size. A keyed LUKS2 cipher check
// admits a cipher only under a volume key of one of its sizes (canUse) and
// rates AES-XTS by the key size's XTS reading (effectiveStrength), as
// discovery pairs them.
var luks2CipherKeyBits = map[Name][]int{
	"aes-xts-plain64":      {256, 512},
	"aes-cbc-essiv:sha256": {256},
	"aes-gcm-random":       {256},
}

// keyAlgorithmOf returns the key algorithm, and for a DHKEM suite the
// curve, a signature, key wrap or suite name is used with: RSA or AES for
// a key wrap, the signing algorithm for a signature
// (signatureKeyAlgorithm), ECDSA on the KEM's curve for a DHKEM suite and
// the ML-KEM name for an ML-KEM suite. A name no single key algorithm
// serves returns false.
func keyAlgorithmOf(kind Kind, name Name) (alg, curve Name, ok bool) {
	switch kind {
	case KindSignature:
		alg, ok = signatureKeyAlgorithm(name)
		return alg, "", ok
	case KindKeyWrap:
		if rsaNames[name] {
			return Name(types.AlgorithmRSA), "", true
		}
		if strings.HasPrefix(string(name), "AES_") {
			return Name(types.AlgorithmAES), "", true
		}
		return "", "", false
	case KindSuite:
		s, err := ParseSuite(string(name))
		if err != nil || s.PostQuantumKEM != "" {
			return "", "", false
		}
		if c, found := strings.CutPrefix(string(s.KEM), dhkemPrefix); found {
			if c == string(types.CurveX25519) {
				return "", "", false
			}
			return Name(types.AlgorithmECDSA), Name(c), true
		}
		return s.KEM, "", true
	}
	return "", "", false
}

// signatureKeyAlgorithm returns the key algorithm a signature name signs
// with: RSA for an RSA signature, ECDSA for an ECDSA one, the name itself
// for Ed25519 and ML-DSA. A hybrid pair signs with two keys, which no
// single key algorithm names, and returns false, as does any other name.
func signatureKeyAlgorithm(name Name) (Name, bool) {
	switch name {
	case Name(types.SigECDSAWithSHA256), Name(types.SigECDSAWithSHA384), Name(types.SigECDSAWithSHA512):
		return Name(types.AlgorithmECDSA), true
	case Name(types.SigEd25519):
		return Name(types.AlgorithmEd25519), true
	case Name(types.QuantumAlgorithmMLDSA44), Name(types.QuantumAlgorithmMLDSA65), Name(types.QuantumAlgorithmMLDSA87):
		return name, true
	}
	if rsaNames[name] && name != Name(types.AlgorithmRSA) {
		return Name(types.AlgorithmRSA), true
	}
	return "", false
}

// issuerSignature returns the signature a CA key of key issues
// certificates with, the selection pkg/ca makes from the issuer's key
// type and curve: SHA-256 with RSA (PKCS #1 v1.5) for an RSA key, ECDSA
// with SHA-384 on P-384, with SHA-512 on P-521 and with SHA-256 on any
// other curve, Ed25519 for an Ed25519 key, and "" for any other key.
func issuerSignature(key *Key) Name {
	switch key.Algorithm {
	case Name(types.AlgorithmRSA):
		return Name(types.SigSHA256WithRSA)
	case Name(types.AlgorithmECDSA):
		switch key.Curve {
		case Name(types.CurveP384):
			return Name(types.SigECDSAWithSHA384)
		case Name(types.CurveP521):
			return Name(types.SigECDSAWithSHA512)
		}
		return Name(types.SigECDSAWithSHA256)
	case Name(types.AlgorithmEd25519):
		return Name(types.SigEd25519)
	}
	return ""
}
