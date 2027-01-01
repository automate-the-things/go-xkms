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

// Package cryptoagility names every cryptographic choice of go-xkms as a
// parameter, per the cryptographic agility contract
// (docs/crypto-agility/engineering.md): the identifier table (§1), the
// class table (§2), the key-encapsulation suite and hybrid name forms (§1),
// negotiation of an ordered offer against an allowed set (§5), and the one
// table that maps names to the values of outside registries (COSE, JOSE,
// X.509, TLS, TPM, LUKS2).
//
// Names are the canonical names of pkg/types, matched exactly, case
// included. An unknown name is refused, never mapped to a near one.
package cryptoagility

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var (
	// ErrNoAllowedAlgorithm is returned when no offered name is in the
	// allowed set (contract §4, §5).
	ErrNoAllowedAlgorithm = errors.New("cryptoagility: no allowed algorithm")

	// ErrAlgorithmRetired is returned for a document or ciphertext under a
	// name retired past its grace period (contract §6).
	ErrAlgorithmRetired = errors.New("cryptoagility: algorithm retired")

	// ErrUnknownAlgorithm is returned for a name outside the identifier
	// table of its kind, including a case-changed name.
	ErrUnknownAlgorithm = errors.New("cryptoagility: unknown algorithm name")

	// ErrMalformedName is returned for a suite or hybrid name that does not
	// follow the grammar of contract §1.
	ErrMalformedName = errors.New("cryptoagility: malformed algorithm name")
)

// Name is an algorithm name: a canonical pkg/types name, a suite name
// "<KEM>/<KDF>/<AEAD>" or a hybrid name "<classical>+<post-quantum>".
type Name string

// Kind is the parameter an algorithm name fills.
type Kind int

// Kinds of contract §1.
const (
	// KindKeyAlgorithm: types.KeyAlgorithmString and the post-quantum key
	// algorithm names of the discovery response.
	KindKeyAlgorithm Kind = iota + 1
	// KindCurve: types.EllipticCurve.
	KindCurve
	// KindHash: types.HashName.
	KindHash
	// KindSignature: types.SignatureAlgorithmName, ML-DSA names and hybrid
	// signature pairs.
	KindSignature
	// KindAEAD: types.AEADAlgorithm.
	KindAEAD
	// KindKeyWrap: types.KeyWrapAlgorithm.
	KindKeyWrap
	// KindSuite: key-encapsulation suites "<KEM>/<KDF>/<AEAD>".
	KindSuite
	// KindLUKS2Cipher: the cryptsetup cipher specs of a LUKS2 data
	// segment that go-luks2 formats ("aes-xts-plain64").
	KindLUKS2Cipher
	// KindLUKS2KeySize: the volume key sizes of a LUKS2 data segment in
	// bits, written in decimal ("512").
	KindLUKS2KeySize
	// KindLUKS2KDF: the key-derivation functions of a LUKS2 keyslot
	// (go-luks2 KDFType).
	KindLUKS2KDF
	// KindLUKS2Integrity: the integrity modes of a LUKS2 data segment, as
	// its header writes them ("hmac(sha256)"), and "none" for a segment
	// that has none.
	KindLUKS2Integrity
	// KindOCICryptCipher: the layer ciphers of the ocicrypt image format
	// ("AES_256_CTR_HMAC_SHA256", its default).
	KindOCICryptCipher
	// KindKeyExchangeGroup: the TLS key-exchange groups of the Go standard
	// library (crypto/tls CurveID), under TLS's own group names
	// ("X25519MLKEM768").
	KindKeyExchangeGroup
	// kindKeyExchangePair: a hybrid key exchange of an IKE proposal, an
	// elliptic curve and an ML-KEM parameter set that are both run
	// ("P-384+ML-KEM-768").
	kindKeyExchangePair
)

var kindNames = map[Kind]string{
	KindKeyAlgorithm:     "key-algorithm",
	KindCurve:            "curve",
	KindHash:             "hash",
	KindSignature:        "signature",
	KindAEAD:             "aead",
	KindKeyWrap:          "key-wrap",
	KindSuite:            "suite",
	KindLUKS2Cipher:      "luks2-cipher",
	KindLUKS2KeySize:     "luks2-key-size",
	KindLUKS2KDF:         "luks2-kdf",
	KindLUKS2Integrity:   "luks2-integrity",
	KindOCICryptCipher:   "ocicrypt-cipher",
	KindKeyExchangeGroup: "key-exchange-group",
	kindKeyExchangePair:  "key-exchange-pair",
}

// The TLS group names pkg/types has no constant for. A group of one
// elliptic curve carries the curve's name (types.EllipticCurve).
const (
	groupX25519MLKEM768     = "X25519MLKEM768"
	groupSecP256r1MLKEM768  = "SecP256r1MLKEM768"
	groupSecP384r1MLKEM1024 = "SecP384r1MLKEM1024"
	groupMLKEM1024          = "MLKEM1024"
)

// String returns the kind's name.
func (k Kind) String() string {
	if s, ok := kindNames[k]; ok {
		return s
	}
	return "Kind(" + strconv.Itoa(int(k)) + ")"
}

// Class is an algorithm class of contract §2.
type Class int

// Classes of contract §2.
const (
	// ClassNone: the kind is not classified (curves, hashes, AEADs); the
	// class table of §2 covers signatures and key establishment.
	ClassNone Class = iota
	// ClassClassical: ECDSA, Ed25519, RSA signatures; DHKEM suites; RSA
	// and AES key wraps.
	ClassClassical
	// ClassPostQuantum: ML-DSA signatures and ML-KEM suites.
	ClassPostQuantum
	// ClassHybrid: a classical and a post-quantum algorithm, both required.
	ClassHybrid
)

// String returns the class's name.
func (c Class) String() string {
	switch c {
	case ClassNone:
		return "none"
	case ClassClassical:
		return "classical"
	case ClassPostQuantum:
		return "post-quantum"
	case ClassHybrid:
		return "hybrid"
	}
	return "Class(" + strconv.Itoa(int(c)) + ")"
}

// ParseClass returns the class a String form names; "" is ClassNone.
func ParseClass(s string) (Class, error) {
	if s == "" {
		return ClassNone, nil
	}
	for c := ClassNone; c <= ClassHybrid; c++ {
		if c.String() == s {
			return c, nil
		}
	}
	return ClassNone, fmt.Errorf("%w: unknown class %q", ErrInvalidPolicy, s)
}

// Identifier is one entry of the identifier table.
type Identifier struct {
	Kind  Kind
	Name  Name
	Class Class
	// OutsideFIPSModule is true when go-xkms implements the primitive
	// outside the Go Cryptographic Module, so it refuses itself in FIPS
	// mode (contract §4: ML-KEM-512), and for the one TLS group crypto/tls
	// does not offer in FIPS mode (X25519). It is not an approved list: in
	// a FIPS build the module refuses non-approved algorithms at run time.
	OutsideFIPSModule bool
}

func entries(kind Kind, class Class, names ...string) []Identifier {
	out := make([]Identifier, 0, len(names))
	for _, n := range names {
		out = append(out, Identifier{Kind: kind, Name: Name(n), Class: class})
	}
	return out
}

// identifierTable is contract §1, written from the pkg/types constants.
var identifierTable = func() []Identifier {
	var t []Identifier
	t = append(t, entries(KindKeyAlgorithm, ClassClassical,
		string(types.AlgorithmRSA), string(types.AlgorithmECDSA),
		string(types.AlgorithmEd25519), string(types.AlgorithmAES))...)
	t = append(t, entries(KindKeyAlgorithm, ClassPostQuantum,
		string(types.QuantumAlgorithmMLDSA44), string(types.QuantumAlgorithmMLDSA65),
		string(types.QuantumAlgorithmMLDSA87))...)
	t = append(t, Identifier{Kind: KindKeyAlgorithm, Name: Name(types.QuantumAlgorithmMLKEM512),
		Class: ClassPostQuantum, OutsideFIPSModule: true})
	t = append(t, entries(KindKeyAlgorithm, ClassPostQuantum,
		string(types.QuantumAlgorithmMLKEM768), string(types.QuantumAlgorithmMLKEM1024))...)
	t = append(t, entries(KindCurve, ClassNone,
		string(types.CurveP256), string(types.CurveP384), string(types.CurveP521),
		string(types.CurveX25519), string(types.CurveEd25519),
		string(types.CurveP224), string(types.CurveSecp256k1))...)
	t = append(t, entries(KindHash, ClassNone,
		string(types.HashSHA256), string(types.HashSHA384), string(types.HashSHA512),
		string(types.HashSHA3_256), string(types.HashSHA3_384), string(types.HashSHA3_512))...)
	t = append(t, entries(KindSignature, ClassClassical,
		string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384),
		string(types.SigECDSAWithSHA512), string(types.SigEd25519),
		string(types.SigSHA256WithRSAPSS), string(types.SigSHA384WithRSAPSS),
		string(types.SigSHA512WithRSAPSS), string(types.SigSHA256WithRSA),
		string(types.SigSHA384WithRSA), string(types.SigSHA512WithRSA))...)
	t = append(t, entries(KindSignature, ClassPostQuantum,
		string(types.QuantumAlgorithmMLDSA44), string(types.QuantumAlgorithmMLDSA65),
		string(types.QuantumAlgorithmMLDSA87))...)
	t = append(t, entries(KindAEAD, ClassNone,
		string(types.AEADAES128GCM), string(types.AEADAES192GCM), string(types.AEADAES256GCM),
		string(types.AEADChaCha20Poly1305), string(types.AEADXChaCha20Poly1305))...)
	t = append(t, entries(KindKeyWrap, ClassClassical,
		string(types.WrapRSAOAEPSHA256), string(types.WrapRSAOAEPSHA384),
		string(types.WrapRSAOAEPSHA512), string(types.WrapRSAAESKWSHA256),
		string(types.WrapAESKWP), string(types.WrapAES256KWP), string(types.WrapAESGCM))...)
	t = append(t, entries(KindKeyExchangeGroup, ClassHybrid,
		groupX25519MLKEM768, groupSecP256r1MLKEM768, groupSecP384r1MLKEM1024)...)
	t = append(t, entries(KindKeyExchangeGroup, ClassPostQuantum, groupMLKEM1024)...)
	t = append(t, Identifier{Kind: KindKeyExchangeGroup, Name: Name(types.CurveX25519),
		Class: ClassClassical, OutsideFIPSModule: true})
	t = append(t, entries(KindKeyExchangeGroup, ClassClassical,
		string(types.CurveP256), string(types.CurveP384), string(types.CurveP521))...)
	return t
}()

// luks2Identifiers are the LUKS2 header values pkg/luks accepts, as
// go-luks2 formats them: its cipher table (aes-xts-plain64 with a 256- or
// 512-bit key, aes-cbc-essiv:sha256 with a 256-bit key, aes-gcm-random with
// a 256-bit key), its keyslot KDFs and its integrity modes, with "none" for
// a segment without one. The HMAC modes go with aes-xts-plain64, and "aead"
// with aes-gcm-random, which has no other mode. They are names of their
// LUKS2 kinds for a policy, not entries of contract §1, so Identifiers does
// not list them. go-luks2 refuses Argon2 in FIPS 140-3 mode, and "aead" with
// its cipher: random-IV AES-GCM under one key across every sector of a disk
// exceeds the invocation bound of SP 800-38D.
var luks2Identifiers = func() []Identifier {
	var t []Identifier
	t = append(t, entries(KindLUKS2Cipher, ClassNone, "aes-xts-plain64", "aes-cbc-essiv:sha256")...)
	t = append(t, Identifier{Kind: KindLUKS2Cipher, Name: "aes-gcm-random", OutsideFIPSModule: true})
	t = append(t, entries(KindLUKS2KeySize, ClassNone, "256", "512")...)
	t = append(t, Identifier{Kind: KindLUKS2KDF, Name: "argon2id", OutsideFIPSModule: true},
		Identifier{Kind: KindLUKS2KDF, Name: "argon2i", OutsideFIPSModule: true},
		Identifier{Kind: KindLUKS2KDF, Name: "pbkdf2"})
	t = append(t, entries(KindLUKS2Integrity, ClassNone, "none", "hmac(sha256)", "hmac(sha512)")...)
	t = append(t, Identifier{Kind: KindLUKS2Integrity, Name: "aead", OutsideFIPSModule: true})
	return t
}()

// ocicryptDefaultCipher is the ocicrypt default layer cipher.
const ocicryptDefaultCipher = "AES_256_CTR_HMAC_SHA256"

// ocicryptIdentifiers are the ocicrypt layer ciphers, as names of
// KindOCICryptCipher, so a policy can allow, retire and rate the format's
// default by name. Like the LUKS2 values they are not entries of contract
// §1, so Identifiers does not list them.
var ocicryptIdentifiers = []Identifier{
	{Kind: KindOCICryptCipher, Name: ocicryptDefaultCipher, Class: ClassClassical},
}

// keyExchangePairs are the hybrid key exchanges an IKE proposal can name.
// They are composed names, so Identifiers does not list them.
var keyExchangePairs = []Identifier{
	{Kind: kindKeyExchangePair, Name: p384MLKEM768Pair, Class: ClassHybrid},
}

var identifierIndex = func() map[Kind]map[Name]Identifier {
	idx := make(map[Kind]map[Name]Identifier)
	for _, id := range slices.Concat(identifierTable, luks2Identifiers, ocicryptIdentifiers, keyExchangePairs) {
		if idx[id.Kind] == nil {
			idx[id.Kind] = make(map[Name]Identifier)
		}
		idx[id.Kind][id.Name] = id
	}
	return idx
}()

// Identifiers returns a copy of the identifier table. Suites and hybrid
// pairs are composed names and are not listed.
func Identifiers() []Identifier {
	return append([]Identifier(nil), identifierTable...)
}

// LUKS2Identifiers returns the LUKS2 header values pkg/luks implements,
// as names of their LUKS2 kinds (cipher, key size, KDF, integrity), so
// discovery can list them as supported (contract §4). An entry with
// OutsideFIPSModule set is refused in FIPS 140-3 mode.
func LUKS2Identifiers() []Identifier {
	return append([]Identifier(nil), luks2Identifiers...)
}

// FormatIdentifiers returns the format values go-xkms implements as names
// of their format kinds: the LUKS2 header values (LUKS2Identifiers) and
// the ocicrypt layer ciphers. Discovery lists them as supported (contract
// §4), so a format's default is judged against the supported and allowed
// sets as any name is. An entry with OutsideFIPSModule set is refused in
// FIPS 140-3 mode.
func FormatIdentifiers() []Identifier {
	return slices.Concat(luks2Identifiers, ocicryptIdentifiers)
}

// Lookup returns the identifier table entry for a single name of a kind,
// matched exactly. A suite or hybrid name is not a table entry; use
// ParseName for those.
func Lookup(kind Kind, name Name) (Identifier, error) {
	if id, ok := identifierIndex[kind][name]; ok {
		return id, nil
	}
	return Identifier{}, fmt.Errorf("%w: %s %q", ErrUnknownAlgorithm, kind, string(name))
}

// ParseName validates s as a name of the kind and returns it: a table
// entry, a hybrid signature pair for KindSignature, or a suite for
// KindSuite.
func ParseName(kind Kind, s string) (Name, error) {
	switch {
	case kind == KindSuite:
		suite, err := ParseSuite(s)
		if err != nil {
			return "", err
		}
		return suite.Name(), nil
	case kind == KindSignature && strings.Contains(s, hybridSeparator):
		h, err := ParseHybrid(s)
		if err != nil {
			return "", err
		}
		return h.Name(), nil
	}
	id, err := Lookup(kind, Name(s))
	if err != nil {
		return "", err
	}
	return id.Name, nil
}

// ClassOf returns the class of a name of a kind (contract §2), parsing
// suite and hybrid names.
func ClassOf(kind Kind, name Name) (Class, error) {
	switch {
	case kind == KindSuite:
		suite, err := ParseSuite(string(name))
		if err != nil {
			return ClassNone, err
		}
		return suite.Class(), nil
	case kind == KindSignature && strings.Contains(string(name), hybridSeparator):
		if _, err := ParseHybrid(string(name)); err != nil {
			return ClassNone, err
		}
		return ClassHybrid, nil
	}
	id, err := Lookup(kind, name)
	if err != nil {
		return ClassNone, err
	}
	return id.Class, nil
}
