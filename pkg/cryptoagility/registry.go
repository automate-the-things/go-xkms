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

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ErrNoRegistryMapping is returned when a name has no value in a registry,
// or a registry value has no name or more than one.
var ErrNoRegistryMapping = errors.New("cryptoagility: no registry mapping")

// Registry is an outside registry whose wire formats carry their own
// algorithm values (contract §1).
type Registry string

// Registries of contract §1.
const (
	// RegistryJOSE: IANA JSON Web Signature and Encryption ("alg", "enc",
	// "kty", "crv").
	RegistryJOSE Registry = "JOSE"
	// RegistryCOSE: IANA COSE algorithms, key types and elliptic curves,
	// written as decimal integers.
	RegistryCOSE Registry = "COSE"
	// RegistryX509: X.509 / PKIX object identifiers, dotted.
	RegistryX509 Registry = "X.509"
	// RegistryTLS: TLS SignatureScheme and NamedGroup code points, hex.
	RegistryTLS Registry = "TLS"
	// RegistryTPM: TCG TPM_ALG_ID and TPM_ECC_CURVE values, hex.
	RegistryTPM Registry = "TPM"
	// RegistryLUKS2: the hash names of a LUKS2 header (cryptsetup's
	// vocabulary).
	RegistryLUKS2 Registry = "LUKS2"
)

// RegistryEntry maps one name of a kind to one registry value.
type RegistryEntry struct {
	Registry Registry
	Kind     Kind
	Name     Name
	Value    string
}

type pair struct {
	name  string
	value string
}

func registryRows(r Registry, k Kind, pairs ...pair) []RegistryEntry {
	out := make([]RegistryEntry, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, RegistryEntry{Registry: r, Kind: k, Name: Name(p.name), Value: p.value})
	}
	return out
}

// registryTable is the one mapping table of contract §1. The X.509
// RSASSA-PSS identifier, which names several of our names because its hash
// is a parameter, is left out. The AKP key type of JOSE and COSE is shared
// by the three ML-DSA names, so its rows map one way: the name of an AKP
// key is that of its "alg", a KindSignature value. Every other row maps
// both ways.
var registryTable = func() []RegistryEntry {
	var t []RegistryEntry
	add := func(r Registry, k Kind, pairs ...pair) { t = append(t, registryRows(r, k, pairs...)...) }

	// JOSE: RFC 7518, RFC 8037, ML-DSA for JOSE and COSE.
	add(RegistryJOSE, KindSignature,
		pair{string(types.SigECDSAWithSHA256), "ES256"},
		pair{string(types.SigECDSAWithSHA384), "ES384"},
		pair{string(types.SigECDSAWithSHA512), "ES512"},
		pair{string(types.SigEd25519), "EdDSA"},
		pair{string(types.SigSHA256WithRSAPSS), "PS256"},
		pair{string(types.SigSHA384WithRSAPSS), "PS384"},
		pair{string(types.SigSHA512WithRSAPSS), "PS512"},
		pair{string(types.SigSHA256WithRSA), "RS256"},
		pair{string(types.SigSHA384WithRSA), "RS384"},
		pair{string(types.SigSHA512WithRSA), "RS512"},
		pair{string(types.QuantumAlgorithmMLDSA44), "ML-DSA-44"},
		pair{string(types.QuantumAlgorithmMLDSA65), "ML-DSA-65"},
		pair{string(types.QuantumAlgorithmMLDSA87), "ML-DSA-87"})
	add(RegistryJOSE, KindAEAD,
		pair{string(types.AEADAES128GCM), "A128GCM"},
		pair{string(types.AEADAES192GCM), "A192GCM"},
		pair{string(types.AEADAES256GCM), "A256GCM"})
	add(RegistryJOSE, KindKeyWrap,
		pair{string(types.WrapRSAOAEPSHA256), "RSA-OAEP-256"},
		pair{string(types.WrapRSAOAEPSHA384), "RSA-OAEP-384"},
		pair{string(types.WrapRSAOAEPSHA512), "RSA-OAEP-512"})
	add(RegistryJOSE, KindKeyAlgorithm,
		pair{string(types.AlgorithmRSA), "RSA"},
		pair{string(types.AlgorithmECDSA), "EC"},
		pair{string(types.AlgorithmEd25519), "OKP"},
		pair{string(types.AlgorithmAES), "oct"},
		pair{string(types.QuantumAlgorithmMLDSA44), "AKP"},
		pair{string(types.QuantumAlgorithmMLDSA65), "AKP"},
		pair{string(types.QuantumAlgorithmMLDSA87), "AKP"})
	add(RegistryJOSE, KindCurve,
		pair{string(types.CurveP256), "P-256"},
		pair{string(types.CurveP384), "P-384"},
		pair{string(types.CurveP521), "P-521"},
		pair{string(types.CurveX25519), "X25519"},
		pair{string(types.CurveEd25519), "Ed25519"},
		pair{string(types.CurveSecp256k1), "secp256k1"})

	// COSE: IANA COSE Algorithms, Key Types, Elliptic Curves.
	add(RegistryCOSE, KindSignature,
		pair{string(types.SigECDSAWithSHA256), "-7"},
		pair{string(types.SigECDSAWithSHA384), "-35"},
		pair{string(types.SigECDSAWithSHA512), "-36"},
		pair{string(types.SigEd25519), "-8"},
		pair{string(types.SigSHA256WithRSAPSS), "-37"},
		pair{string(types.SigSHA384WithRSAPSS), "-38"},
		pair{string(types.SigSHA512WithRSAPSS), "-39"},
		pair{string(types.SigSHA256WithRSA), "-257"},
		pair{string(types.SigSHA384WithRSA), "-258"},
		pair{string(types.SigSHA512WithRSA), "-259"},
		pair{string(types.QuantumAlgorithmMLDSA44), "-48"},
		pair{string(types.QuantumAlgorithmMLDSA65), "-49"},
		pair{string(types.QuantumAlgorithmMLDSA87), "-50"})
	add(RegistryCOSE, KindAEAD,
		pair{string(types.AEADAES128GCM), "1"},
		pair{string(types.AEADAES192GCM), "2"},
		pair{string(types.AEADAES256GCM), "3"},
		pair{string(types.AEADChaCha20Poly1305), "24"})
	add(RegistryCOSE, KindHash,
		pair{string(types.HashSHA256), "-16"},
		pair{string(types.HashSHA384), "-43"},
		pair{string(types.HashSHA512), "-44"})
	add(RegistryCOSE, KindKeyWrap,
		pair{string(types.WrapRSAOAEPSHA256), "-41"},
		pair{string(types.WrapRSAOAEPSHA512), "-42"})
	add(RegistryCOSE, KindKeyAlgorithm,
		pair{string(types.AlgorithmEd25519), "1"},
		pair{string(types.AlgorithmECDSA), "2"},
		pair{string(types.AlgorithmRSA), "3"},
		pair{string(types.AlgorithmAES), "4"},
		pair{string(types.QuantumAlgorithmMLDSA44), "7"},
		pair{string(types.QuantumAlgorithmMLDSA65), "7"},
		pair{string(types.QuantumAlgorithmMLDSA87), "7"})
	add(RegistryCOSE, KindCurve,
		pair{string(types.CurveP256), "1"},
		pair{string(types.CurveP384), "2"},
		pair{string(types.CurveP521), "3"},
		pair{string(types.CurveX25519), "4"},
		pair{string(types.CurveEd25519), "6"},
		pair{string(types.CurveSecp256k1), "8"})

	// X.509: PKIX, RFC 5758, RFC 8410, NIST CSOR (ML-DSA, ML-KEM, hashes).
	add(RegistryX509, KindSignature,
		pair{string(types.SigECDSAWithSHA256), "1.2.840.10045.4.3.2"},
		pair{string(types.SigECDSAWithSHA384), "1.2.840.10045.4.3.3"},
		pair{string(types.SigECDSAWithSHA512), "1.2.840.10045.4.3.4"},
		pair{string(types.SigEd25519), "1.3.101.112"},
		pair{string(types.SigSHA256WithRSA), "1.2.840.113549.1.1.11"},
		pair{string(types.SigSHA384WithRSA), "1.2.840.113549.1.1.12"},
		pair{string(types.SigSHA512WithRSA), "1.2.840.113549.1.1.13"},
		pair{string(types.QuantumAlgorithmMLDSA44), "2.16.840.1.101.3.4.3.17"},
		pair{string(types.QuantumAlgorithmMLDSA65), "2.16.840.1.101.3.4.3.18"},
		pair{string(types.QuantumAlgorithmMLDSA87), "2.16.840.1.101.3.4.3.19"})
	add(RegistryX509, KindKeyAlgorithm,
		pair{string(types.AlgorithmRSA), "1.2.840.113549.1.1.1"},
		pair{string(types.AlgorithmECDSA), "1.2.840.10045.2.1"},
		pair{string(types.AlgorithmEd25519), "1.3.101.112"},
		pair{string(types.QuantumAlgorithmMLDSA44), "2.16.840.1.101.3.4.3.17"},
		pair{string(types.QuantumAlgorithmMLDSA65), "2.16.840.1.101.3.4.3.18"},
		pair{string(types.QuantumAlgorithmMLDSA87), "2.16.840.1.101.3.4.3.19"},
		pair{string(types.QuantumAlgorithmMLKEM512), "2.16.840.1.101.3.4.4.1"},
		pair{string(types.QuantumAlgorithmMLKEM768), "2.16.840.1.101.3.4.4.2"},
		pair{string(types.QuantumAlgorithmMLKEM1024), "2.16.840.1.101.3.4.4.3"})
	add(RegistryX509, KindCurve,
		pair{string(types.CurveP224), "1.3.132.0.33"},
		pair{string(types.CurveP256), "1.2.840.10045.3.1.7"},
		pair{string(types.CurveP384), "1.3.132.0.34"},
		pair{string(types.CurveP521), "1.3.132.0.35"},
		pair{string(types.CurveSecp256k1), "1.3.132.0.10"})
	add(RegistryX509, KindHash,
		pair{string(types.HashSHA256), "2.16.840.1.101.3.4.2.1"},
		pair{string(types.HashSHA384), "2.16.840.1.101.3.4.2.2"},
		pair{string(types.HashSHA512), "2.16.840.1.101.3.4.2.3"},
		pair{string(types.HashSHA3_256), "2.16.840.1.101.3.4.2.8"},
		pair{string(types.HashSHA3_384), "2.16.840.1.101.3.4.2.9"},
		pair{string(types.HashSHA3_512), "2.16.840.1.101.3.4.2.10"})
	add(RegistryX509, KindAEAD,
		pair{string(types.AEADAES128GCM), "2.16.840.1.101.3.4.1.6"},
		pair{string(types.AEADAES192GCM), "2.16.840.1.101.3.4.1.26"},
		pair{string(types.AEADAES256GCM), "2.16.840.1.101.3.4.1.46"})
	add(RegistryX509, KindKeyWrap,
		pair{string(types.WrapAES256KWP), "2.16.840.1.101.3.4.1.48"})

	// TLS: RFC 9846 SignatureScheme and NamedGroup; ML-DSA and ML-KEM code
	// points of the IANA TLS registries.
	add(RegistryTLS, KindSignature,
		pair{string(types.SigECDSAWithSHA256), "0x0403"},
		pair{string(types.SigECDSAWithSHA384), "0x0503"},
		pair{string(types.SigECDSAWithSHA512), "0x0603"},
		pair{string(types.SigEd25519), "0x0807"},
		pair{string(types.SigSHA256WithRSAPSS), "0x0804"},
		pair{string(types.SigSHA384WithRSAPSS), "0x0805"},
		pair{string(types.SigSHA512WithRSAPSS), "0x0806"},
		pair{string(types.SigSHA256WithRSA), "0x0401"},
		pair{string(types.SigSHA384WithRSA), "0x0501"},
		pair{string(types.SigSHA512WithRSA), "0x0601"},
		pair{string(types.QuantumAlgorithmMLDSA44), "0x0904"},
		pair{string(types.QuantumAlgorithmMLDSA65), "0x0905"},
		pair{string(types.QuantumAlgorithmMLDSA87), "0x0906"})
	add(RegistryTLS, KindCurve,
		pair{string(types.CurveP256), "0x0017"},
		pair{string(types.CurveP384), "0x0018"},
		pair{string(types.CurveP521), "0x0019"},
		pair{string(types.CurveX25519), "0x001D"})
	add(RegistryTLS, KindKeyAlgorithm,
		pair{string(types.QuantumAlgorithmMLKEM512), "0x0200"},
		pair{string(types.QuantumAlgorithmMLKEM768), "0x0201"},
		pair{string(types.QuantumAlgorithmMLKEM1024), "0x0202"})
	add(RegistryTLS, KindKeyExchangeGroup,
		pair{groupX25519MLKEM768, "0x11EC"},
		pair{groupSecP256r1MLKEM768, "0x11EB"},
		pair{groupSecP384r1MLKEM1024, "0x11ED"},
		pair{groupMLKEM1024, "0x0202"},
		pair{string(types.CurveX25519), "0x001D"},
		pair{string(types.CurveP256), "0x0017"},
		pair{string(types.CurveP384), "0x0018"},
		pair{string(types.CurveP521), "0x0019"})

	// TPM: TCG Algorithm Registry, TPM_ALG_ID and TPM_ECC_CURVE.
	add(RegistryTPM, KindKeyAlgorithm,
		pair{string(types.AlgorithmRSA), "0x0001"},
		pair{string(types.AlgorithmAES), "0x0006"},
		pair{string(types.AlgorithmECDSA), "0x0023"})
	add(RegistryTPM, KindHash,
		pair{string(types.HashSHA256), "0x000B"},
		pair{string(types.HashSHA384), "0x000C"},
		pair{string(types.HashSHA512), "0x000D"},
		pair{string(types.HashSHA3_256), "0x0027"},
		pair{string(types.HashSHA3_384), "0x0028"},
		pair{string(types.HashSHA3_512), "0x0029"})
	add(RegistryTPM, KindCurve,
		pair{string(types.CurveP224), "0x0002"},
		pair{string(types.CurveP256), "0x0003"},
		pair{string(types.CurveP384), "0x0004"},
		pair{string(types.CurveP521), "0x0005"})

	// LUKS2: header hash names.
	add(RegistryLUKS2, KindHash,
		pair{string(types.HashSHA256), "sha256"},
		pair{string(types.HashSHA384), "sha384"},
		pair{string(types.HashSHA512), "sha512"})
	return t
}()

type registryKey struct {
	registry Registry
	kind     Kind
	key      string
}

// registryToName leaves out a value several names share, so a reverse
// lookup never picks one of them.
var registryToValue, registryToName = func() (map[registryKey]string, map[registryKey]Name) {
	toValue := make(map[registryKey]string, len(registryTable))
	toName := make(map[registryKey]Name, len(registryTable))
	uses := make(map[registryKey]int, len(registryTable))
	for _, e := range registryTable {
		toValue[registryKey{e.Registry, e.Kind, string(e.Name)}] = e.Value
		value := registryKey{e.Registry, e.Kind, e.Value}
		uses[value]++
		if uses[value] > 1 {
			delete(toName, value)
			continue
		}
		toName[value] = e.Name
	}
	return toValue, toName
}()

// RegistryEntries returns a copy of the registry mapping table.
func RegistryEntries() []RegistryEntry {
	return append([]RegistryEntry(nil), registryTable...)
}

// ToRegistry returns the registry value of a name of a kind.
func ToRegistry(r Registry, kind Kind, name Name) (string, error) {
	if v, ok := registryToValue[registryKey{r, kind, string(name)}]; ok {
		return v, nil
	}
	return "", fmt.Errorf("%w: %s %s %q", ErrNoRegistryMapping, r, kind, string(name))
}

// FromRegistry returns the name of a registry value of a kind, matched
// exactly. A value several names share, the AKP key type of JOSE and COSE,
// gives ErrNoRegistryMapping: look up the key's "alg" as a KindSignature
// value instead.
func FromRegistry(r Registry, kind Kind, value string) (Name, error) {
	if n, ok := registryToName[registryKey{r, kind, value}]; ok {
		return n, nil
	}
	return "", fmt.Errorf("%w: %s %s value %q", ErrNoRegistryMapping, r, kind, value)
}
