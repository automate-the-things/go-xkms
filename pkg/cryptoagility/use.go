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
	"crypto/fips140"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ErrUnknownUse is returned for a use outside the table of contract §3.
var ErrUnknownUse = errors.New("cryptoagility: unknown use")

// Use is one cryptographic parameter of contract §3: what the stack uses
// an algorithm for. A row of §3 that carries two parameters (a unit
// certificate's key algorithm and curve) is two uses.
type Use string

// ErrFormatDefault is returned by Choose for a use whose default is the
// format's own value (DefaultFromFormat), not a name of the identifier
// table: the caller takes FormatDefault.
var ErrFormatDefault = errors.New("cryptoagility: the use's default is the format's own value")

// DefaultSource says where a use's default comes from (contract §3).
type DefaultSource int

const (
	// DefaultFromName: the default is a name of the identifier table
	// (Defaults).
	DefaultFromName DefaultSource = iota
	// DefaultFromFormat: the default is the format's own value
	// (FormatDefault), such as the ocicrypt default cipher or a LUKS2
	// header value.
	DefaultFromFormat
	// DefaultFromKey: the default is the algorithm of the key the use is
	// made with (a CA's or a log's key): Allowed under that Key gives the
	// key's names and Choose the strongest of them.
	DefaultFromKey
)

// String returns the source's name.
func (d DefaultSource) String() string {
	switch d {
	case DefaultFromName:
		return "name"
	case DefaultFromFormat:
		return "format"
	case DefaultFromKey:
		return "key"
	}
	return fmt.Sprintf("DefaultSource(%d)", int(d))
}

// Uses of contract §3, one per parameter of each row.
const (
	// UseKeyReleaseWrap: the key-encapsulation suite of a key release
	// (attested-key-release).
	UseKeyReleaseWrap Use = "key-release-wrap"
	// UseEvidenceBindingDigest: the hash binding evidence to a release.
	UseEvidenceBindingDigest Use = "evidence-binding-digest"
	// UseMeasurementLogDigest: the hash of measurement log entries.
	UseMeasurementLogDigest Use = "measurement-log-digest"
	// UseImageLayerKeyWrap: the key wrap or suite of an image layer key
	// (image-key-wrap).
	UseImageLayerKeyWrap Use = "image-layer-key-wrap"
	// UseStateDataKey: the data key algorithm of OpenTofu state and plan
	// data (state-key-provider).
	UseStateDataKey Use = "state-data-key"
	// UseImageLayerCipher: the cipher of an image layer; the ocicrypt
	// default cipher, or an AEAD of the registry where the format allows
	// one.
	UseImageLayerCipher Use = "image-layer-cipher"
	// UseSignedDocument: the signature algorithm, or hybrid pair, of a
	// document of the stack signed in a DSSE envelope.
	UseSignedDocument Use = "signed-document"
	// UseUnitCertificateKey: the subject key algorithm of a unit or node
	// certificate.
	UseUnitCertificateKey Use = "unit-certificate-key"
	// UseUnitCertificateCurve: the subject key curve of a unit or node
	// certificate.
	UseUnitCertificateCurve Use = "unit-certificate-curve"
	// UseCertificateIssuerSignature: the issuer's signature algorithm on
	// a unit or node certificate, as the tenant CA's key gives.
	UseCertificateIssuerSignature Use = "certificate-issuer-signature"
	// UseServiceAccountToken: the signature algorithm of a Kubernetes
	// service-account token.
	UseServiceAccountToken Use = "service-account-token"
	// UseTransparencyLogSignature: the signature algorithms of a
	// transparency-log head, more than one allowed; the log key's
	// algorithm, with an ML-DSA co-signature when the tenant has one.
	UseTransparencyLogSignature Use = "transparency-log-signature"
	// UseLUKS2Cipher: the cipher of a LUKS2 volume (luks-key-release), a
	// LUKS2 header value.
	UseLUKS2Cipher Use = "luks2-cipher"
	// UseLUKS2KeySize: the volume key size of a LUKS2 volume.
	UseLUKS2KeySize Use = "luks2-key-size"
	// UseLUKS2KDF: the key-derivation function of a LUKS2 keyslot.
	UseLUKS2KDF Use = "luks2-kdf"
	// UseLUKS2Integrity: the integrity mode of a LUKS2 volume.
	UseLUKS2Integrity Use = "luks2-integrity"
	// UseStoredSecret: the AEAD of stored secrets and sealed blobs.
	UseStoredSecret Use = "stored-secret"
	// UseKeyServiceWrap: the key wrap between keys in the key service.
	UseKeyServiceWrap Use = "key-service-wrap"
	// UseChannelKeyExchange: the key-exchange group of a TLS or QUIC
	// channel. A policy that requires the hybrid class leaves only the
	// groups that combine an elliptic curve with ML-KEM.
	UseChannelKeyExchange Use = "channel-key-exchange"

	// UseSeedSignature: the signature algorithm, or hybrid pair, of a seed.
	UseSeedSignature Use = "seed-signature"
	// UseDevicePolicyStatement: the signature algorithm, or hybrid pair, of
	// a device-share policy statement.
	UseDevicePolicyStatement Use = "device-policy-statement"
	// UseReferenceValue: the signature algorithm of signed reference
	// values (CoRIM in COSE_Sign1).
	UseReferenceValue Use = "reference-value"
	// UseKeyServiceSignature: the signature algorithm a key in the key
	// service signs with for its caller.
	UseKeyServiceSignature Use = "key-service-signature"
	// UseDPoPProof: the signature algorithm of a proof of possession (RFC
	// 9449), one the outside authorization server accepts.
	UseDPoPProof Use = "dpop-proof"

	// The uses of the layers above. go-xkms makes nothing under them; they
	// are names a policy can set.

	// UseAccessTokenSignature: the signature algorithm of an access token.
	UseAccessTokenSignature Use = "access-token-signature"
	// UseIDTokenSignature: the signature algorithm of an ID token.
	UseIDTokenSignature Use = "id-token-signature"
	// UseImageSignature: the signature algorithm, or hybrid pair, of an
	// image signature.
	UseImageSignature Use = "image-signature"
	// UseProvenanceSignature: the signature algorithm, or hybrid pair, of a
	// provenance statement.
	UseProvenanceSignature Use = "provenance-signature"
	// UsePackageSignature: the signature algorithm, or hybrid pair, of a
	// package.
	UsePackageSignature Use = "package-signature"
	// UseIPsecKeyExchange: the key exchange of an IKE proposal between
	// nodes: an elliptic curve, an ML-KEM parameter set, or the hybrid
	// P-384+ML-KEM-768, which runs both.
	UseIPsecKeyExchange Use = "ipsec-key-exchange"
	// UseIPsecAuthentication: the signature algorithm of an IPsec tunnel
	// certificate, one the IKE program verifies.
	UseIPsecAuthentication Use = "ipsec-authentication"
)

// useInfo is one row of the use table.
type useInfo struct {
	use Use
	// kinds are the kinds a name of the use may be, in order; their name
	// spaces do not overlap.
	kinds []Kind
	// defaults are tried in order: the first one in the allowed set is
	// the default (§3 gives a second default for a wrap to an RSA key).
	// Empty unless source is DefaultFromName.
	defaults []Name
	// source is where the default comes from.
	source DefaultSource
	// formatDefault is the format's own default value for
	// DefaultFromFormat; empty when §3 leaves it to the format's
	// implementation (pkg/luks).
	formatDefault string
}

// fromName, fromFormat and fromKey build the rows of useTable.
func fromName(u Use, kinds []Kind, defaults ...Name) useInfo {
	return useInfo{use: u, kinds: kinds, defaults: defaults, source: DefaultFromName}
}

func fromFormat(u Use, kinds []Kind, value string) useInfo {
	return useInfo{use: u, kinds: kinds, source: DefaultFromFormat, formatDefault: value}
}

func fromKey(u Use, kinds []Kind) useInfo {
	return useInfo{use: u, kinds: kinds, source: DefaultFromKey}
}

// useTable is contract §3, in its order. The LUKS2 uses carry LUKS2
// header values of their own kinds (the values pkg/luks accepts), so a
// policy can allow, retire and set minimums for them; pkg/luks sets the
// values.
var useTable = []useInfo{
	fromName(UseKeyReleaseWrap, []Kind{KindSuite},
		Name(dhkemPrefix+string(types.CurveP256)+suiteSeparator+
			hkdfPrefix+string(types.HashSHA256)+suiteSeparator+string(types.AEADAES256GCM))),
	fromName(UseEvidenceBindingDigest, []Kind{KindHash}, Name(types.HashSHA512)),
	fromName(UseMeasurementLogDigest, []Kind{KindHash}, Name(types.HashSHA384)),
	fromName(UseImageLayerKeyWrap, []Kind{KindKeyWrap, KindSuite}, Name(types.WrapAES256KWP)),
	fromName(UseStateDataKey, []Kind{KindAEAD}, Name(types.AEADAES256GCM)),
	// The ocicrypt default is a name of its own kind (names.go), rated
	// as AES-256-CTR with HMAC-SHA256 (strength.go).
	fromFormat(UseImageLayerCipher, []Kind{KindAEAD, KindOCICryptCipher}, ocicryptDefaultCipher),
	fromName(UseSignedDocument, []Kind{KindSignature}, Name(types.SigECDSAWithSHA384)),
	fromName(UseUnitCertificateKey, []Kind{KindKeyAlgorithm}, Name(types.AlgorithmECDSA)),
	fromName(UseUnitCertificateCurve, []Kind{KindCurve}, Name(types.CurveP256)),
	fromKey(UseCertificateIssuerSignature, []Kind{KindSignature}),
	fromName(UseServiceAccountToken, []Kind{KindSignature}, Name(types.SigECDSAWithSHA256)),
	fromKey(UseTransparencyLogSignature, []Kind{KindSignature}),
	// The LUKS2 format defaults are rated as their names are (strength.go).
	fromFormat(UseLUKS2Cipher, []Kind{KindLUKS2Cipher}, "aes-xts-plain64"),
	// go-luks2's DefaultKeySize; the KDF default depends on FIPS mode
	// (FormatDefault).
	fromFormat(UseLUKS2KeySize, []Kind{KindLUKS2KeySize}, "512"),
	fromFormat(UseLUKS2KDF, []Kind{KindLUKS2KDF}, ""),
	fromFormat(UseLUKS2Integrity, []Kind{KindLUKS2Integrity}, "none"),
	fromName(UseStoredSecret, []Kind{KindAEAD}, Name(types.AEADAES256GCM)),
	fromName(UseKeyServiceWrap, []Kind{KindKeyWrap},
		Name(types.WrapAES256KWP), Name(types.WrapRSAOAEPSHA256)),
	// The default in FIPS mode is another one (Defaults).
	fromName(UseChannelKeyExchange, []Kind{KindKeyExchangeGroup}, groupX25519MLKEM768),

	// The classical defaults of formats that carry no hybrid pair yet.
	fromName(UseSeedSignature, []Kind{KindSignature}, Name(types.SigECDSAWithSHA384)),
	fromName(UseDevicePolicyStatement, []Kind{KindSignature}, Name(types.SigEd25519)),
	fromName(UseReferenceValue, []Kind{KindSignature}, Name(types.SigECDSAWithSHA384)),
	// A request that names no hash is signed under SHA-256, the hash callers
	// verify with, while the policies allow it. The RSA names need no entry:
	// they rate alike with no key, and Choose takes the lowest, SHA-256's.
	fromName(UseKeyServiceSignature, []Kind{KindSignature},
		Name(types.SigECDSAWithSHA256), Name(types.SigECDSAWithSHA384)),
	fromName(UseDPoPProof, []Kind{KindSignature}, Name(types.SigECDSAWithSHA256)),
	// The uses of the layers above.
	fromName(UseAccessTokenSignature, []Kind{KindSignature}, ecdsaMLDSAPair),
	fromName(UseIDTokenSignature, []Kind{KindSignature}, ecdsaMLDSAPair),
	fromName(UseImageSignature, []Kind{KindSignature}, ecdsaMLDSAPair),
	fromName(UseProvenanceSignature, []Kind{KindSignature}, ecdsaMLDSAPair),
	fromName(UsePackageSignature, []Kind{KindSignature}, ecdsaMLDSAPair),
	// The default is one proposal that runs both exchanges.
	fromName(UseIPsecKeyExchange, []Kind{KindCurve, KindKeyAlgorithm, kindKeyExchangePair}, p384MLKEM768Pair),
	fromName(UseIPsecAuthentication, []Kind{KindSignature}, Name(types.SigECDSAWithSHA384)),
}

// ecdsaMLDSAPair is the hybrid pair of contract §3: ECDSA with SHA-384 and
// ML-DSA-65, both required.
const ecdsaMLDSAPair = Name(string(types.SigECDSAWithSHA384) + hybridSeparator + string(types.QuantumAlgorithmMLDSA65))

// p384MLKEM768Pair is the hybrid key exchange of contract §3 for IPsec:
// P-384 and ML-KEM-768 in one IKE proposal, both run.
const p384MLKEM768Pair = Name(string(types.CurveP384) + hybridSeparator + string(types.QuantumAlgorithmMLKEM768))

var useIndex = func() map[Use]useInfo {
	idx := make(map[Use]useInfo, len(useTable))
	for _, u := range useTable {
		idx[u.use] = u
	}
	return idx
}()

// Uses returns every use, in the order of contract §3.
func Uses() []Use {
	out := make([]Use, 0, len(useTable))
	for _, u := range useTable {
		out = append(out, u.use)
	}
	return out
}

// ParseUse returns the use named s, matched exactly.
func ParseUse(s string) (Use, error) {
	if _, ok := useIndex[Use(s)]; !ok {
		return "", fmt.Errorf("%w: %q", ErrUnknownUse, s)
	}
	return Use(s), nil
}

// Kinds returns the kinds a name of the use may be; nil for an unknown use.
func (u Use) Kinds() []Kind {
	info, ok := useIndex[u]
	if !ok {
		return nil
	}
	return append([]Kind(nil), info.kinds...)
}

// Defaults returns the use's defaults of contract §3 in order: the first
// one in the allowed set is the default. The default group of
// UseChannelKeyExchange is "SecP256r1MLKEM768" in FIPS 140 mode and
// "X25519MLKEM768" otherwise. Nil for an unknown use.
func (u Use) Defaults() []Name {
	if u == UseChannelKeyExchange && fips140.Enabled() {
		return []Name{groupSecP256r1MLKEM768}
	}
	info, ok := useIndex[u]
	if !ok {
		return nil
	}
	return append([]Name(nil), info.defaults...)
}

// DefaultSource returns where the use's default comes from; an unknown
// use reports DefaultFromName with no defaults.
func (u Use) DefaultSource() DefaultSource {
	return useIndex[u].source
}

// FormatDefault returns the format's own default value of a
// DefaultFromFormat use, the value the format writes when the call names
// none: "aes-xts-plain64" for a LUKS2 cipher, "512" for its key size
// (go-luks2 DefaultKeySize) and, for its KDF, "pbkdf2" in FIPS 140 mode and
// "argon2id" otherwise (go-luks2 DefaultKDFType). Empty for another source.
func (u Use) FormatDefault() string {
	if u == UseLUKS2KDF {
		if fips140.Enabled() {
			return "pbkdf2"
		}
		return "argon2id"
	}
	return useIndex[u].formatDefault
}

// KindOf returns the kind the name fills for the use: the first of the
// use's kinds the name parses as. A use with no kind takes no name and
// returns ErrUnknownAlgorithm, as does an IPsec key exchange with a name of
// its kinds that is no key exchange (ipsecKeyExchanges), such as RSA.
func (u Use) KindOf(name Name) (Kind, error) {
	info, ok := useIndex[u]
	if !ok {
		return 0, fmt.Errorf("%w: %q", ErrUnknownUse, string(u))
	}
	if len(info.kinds) == 0 {
		return 0, fmt.Errorf("use %s takes no name of the identifier table: %w: %q", u, ErrUnknownAlgorithm, string(name))
	}
	if u == UseIPsecKeyExchange && !ipsecKeyExchanges[name] {
		return 0, fmt.Errorf("use %s: %w: %q is no key exchange", u, ErrUnknownAlgorithm, string(name))
	}
	var first error
	for _, k := range info.kinds {
		if _, err := ParseName(k, string(name)); err == nil {
			return k, nil
		} else if first == nil {
			first = err
		}
	}
	return 0, fmt.Errorf("use %s: %w", u, first)
}

// outsideFIPS reports whether a valid name of the kind is implemented
// outside the Go Cryptographic Module.
func outsideFIPS(kind Kind, name Name) bool {
	if kind == KindSuite {
		s, err := ParseSuite(string(name))
		return err == nil && s.OutsideFIPSModule()
	}
	id, err := Lookup(kind, name)
	return err == nil && id.OutsideFIPSModule
}
