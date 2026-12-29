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

// Package cryptoagility re-exports go-xkms's cryptographic agility names
// for SDK consumers: the identifier and class tables, suite and hybrid
// names, negotiation, the uses with their defaults, policies, the allowed
// set, the strength and hash output tables, the registry mapping table,
// and the permit checks of new use, verification, key creation and RSA
// modulus. The implementation
// is pkg/cryptoagility.
package cryptoagility

import pkgca "github.com/jeremyhahn/go-xkms/pkg/cryptoagility"

// Types.
type (
	// Name is an algorithm name, suite name or hybrid name.
	Name = pkgca.Name
	// Kind is the parameter an algorithm name fills.
	Kind = pkgca.Kind
	// Class is an algorithm class: classical, post-quantum or hybrid.
	Class = pkgca.Class
	// Identifier is one entry of the identifier table.
	Identifier = pkgca.Identifier
	// Set is a set of algorithm names.
	Set = pkgca.Set
	// Suite is a key-encapsulation suite.
	Suite = pkgca.Suite
	// Hybrid is a hybrid signature pair.
	Hybrid = pkgca.Hybrid
	// Registry is an outside algorithm registry.
	Registry = pkgca.Registry
	// RegistryEntry maps one name to one registry value.
	RegistryEntry = pkgca.RegistryEntry
	// Use is one cryptographic parameter of the stack, with defaults.
	Use = pkgca.Use
	// Policy is an operator or tenant algorithm policy.
	Policy = pkgca.Policy
	// UsePolicy limits one use.
	UsePolicy = pkgca.UsePolicy
	// Retirement retires a name from new use.
	Retirement = pkgca.Retirement
	// Key is the key a call uses: its algorithm and own parameters.
	Key = pkgca.Key
	// DefaultSource says where a use's default comes from.
	DefaultSource = pkgca.DefaultSource
)

// Constants.
const (
	KindKeyAlgorithm = pkgca.KindKeyAlgorithm
	KindCurve        = pkgca.KindCurve
	KindHash         = pkgca.KindHash
	KindSignature    = pkgca.KindSignature
	KindAEAD         = pkgca.KindAEAD
	KindKeyWrap      = pkgca.KindKeyWrap
	KindSuite        = pkgca.KindSuite

	KindLUKS2Cipher    = pkgca.KindLUKS2Cipher
	KindLUKS2KeySize   = pkgca.KindLUKS2KeySize
	KindLUKS2KDF       = pkgca.KindLUKS2KDF
	KindLUKS2Integrity = pkgca.KindLUKS2Integrity
	KindOCICryptCipher = pkgca.KindOCICryptCipher

	KindKeyExchangeGroup = pkgca.KindKeyExchangeGroup

	DefaultFromName   = pkgca.DefaultFromName
	DefaultFromFormat = pkgca.DefaultFromFormat
	DefaultFromKey    = pkgca.DefaultFromKey

	ClassNone        = pkgca.ClassNone
	ClassClassical   = pkgca.ClassClassical
	ClassPostQuantum = pkgca.ClassPostQuantum
	ClassHybrid      = pkgca.ClassHybrid

	RegistryJOSE  = pkgca.RegistryJOSE
	RegistryCOSE  = pkgca.RegistryCOSE
	RegistryX509  = pkgca.RegistryX509
	RegistryTLS   = pkgca.RegistryTLS
	RegistryTPM   = pkgca.RegistryTPM
	RegistryLUKS2 = pkgca.RegistryLUKS2

	UseKeyReleaseWrap        = pkgca.UseKeyReleaseWrap
	UseEvidenceBindingDigest = pkgca.UseEvidenceBindingDigest
	UseMeasurementLogDigest  = pkgca.UseMeasurementLogDigest
	UseImageLayerKeyWrap     = pkgca.UseImageLayerKeyWrap
	UseSignedDocument        = pkgca.UseSignedDocument
	UseUnitCertificateKey    = pkgca.UseUnitCertificateKey
	UseUnitCertificateCurve  = pkgca.UseUnitCertificateCurve
	UseServiceAccountToken   = pkgca.UseServiceAccountToken
	UseStateDataKey          = pkgca.UseStateDataKey
	UseStoredSecret          = pkgca.UseStoredSecret
	UseKeyServiceWrap        = pkgca.UseKeyServiceWrap

	UseImageLayerCipher           = pkgca.UseImageLayerCipher
	UseCertificateIssuerSignature = pkgca.UseCertificateIssuerSignature
	UseTransparencyLogSignature   = pkgca.UseTransparencyLogSignature
	UseLUKS2Cipher                = pkgca.UseLUKS2Cipher
	UseLUKS2KeySize               = pkgca.UseLUKS2KeySize
	UseLUKS2KDF                   = pkgca.UseLUKS2KDF
	UseLUKS2Integrity             = pkgca.UseLUKS2Integrity
	UseChannelKeyExchange         = pkgca.UseChannelKeyExchange

	UseSeedSignature         = pkgca.UseSeedSignature
	UseDevicePolicyStatement = pkgca.UseDevicePolicyStatement
	UseReferenceValue        = pkgca.UseReferenceValue
	UseKeyServiceSignature   = pkgca.UseKeyServiceSignature
	UseDPoPProof             = pkgca.UseDPoPProof
	UseAccessTokenSignature  = pkgca.UseAccessTokenSignature
	UseIDTokenSignature      = pkgca.UseIDTokenSignature
	UseImageSignature        = pkgca.UseImageSignature
	UseProvenanceSignature   = pkgca.UseProvenanceSignature
	UsePackageSignature      = pkgca.UsePackageSignature
	UseIPsecKeyExchange      = pkgca.UseIPsecKeyExchange
	UseIPsecAuthentication   = pkgca.UseIPsecAuthentication

	// MaxPolicyBits is the largest minimum a policy may set, in bits.
	MaxPolicyBits = pkgca.MaxPolicyBits
)

// Functions.
var (
	// Identifiers returns a copy of the identifier table.
	Identifiers = pkgca.Identifiers
	// Lookup returns the identifier table entry of a name of a kind.
	Lookup = pkgca.Lookup
	// ParseName validates a name of a kind, suites and hybrids included.
	ParseName = pkgca.ParseName
	// ClassOf returns the class of a name of a kind.
	ClassOf = pkgca.ClassOf
	// ParseClass returns the class a String form names; "" is ClassNone.
	ParseClass = pkgca.ParseClass
	// ParseSuite parses a key-encapsulation suite name.
	ParseSuite = pkgca.ParseSuite
	// ParseHybrid parses a hybrid signature name.
	ParseHybrid = pkgca.ParseHybrid
	// NewSet returns a Set of names.
	NewSet = pkgca.NewSet
	// Negotiate returns the first offered name in the allowed set.
	Negotiate = pkgca.Negotiate
	// RegistryEntries returns a copy of the registry mapping table.
	RegistryEntries = pkgca.RegistryEntries
	// ToRegistry returns the registry value of a name.
	ToRegistry = pkgca.ToRegistry
	// FromRegistry returns the name of a registry value.
	FromRegistry = pkgca.FromRegistry
	// Uses returns every use.
	Uses = pkgca.Uses
	// ParseUse returns the use of a name.
	ParseUse = pkgca.ParseUse
	// Allowed returns the allowed set of a call for a use.
	Allowed = pkgca.Allowed
	// Choose returns the default or the strongest allowed name of a use.
	Choose = pkgca.Choose
	// Strength returns a name's security strength in bits.
	Strength = pkgca.Strength
	// ListsUse reports whether the operator or tenant policy lists a use.
	ListsUse = pkgca.ListsUse
	// Permit checks a name for new use against the policies of a use.
	Permit = pkgca.Permit
	// PermitVerify checks a name for verification against the policies of a
	// use; a retired name verifies until its VerifyUntil date.
	PermitVerify = pkgca.PermitVerify
	// PermitAny checks that the policies of a use permit at least one name,
	// as key creation does.
	PermitAny = pkgca.PermitAny
	// HashOutput returns the output in bits of the hash a name names.
	HashOutput = pkgca.HashOutput
	// RSAModulusPermitted reports whether an RSA modulus meets a use's
	// minimum under the operator and tenant policies.
	RSAModulusPermitted = pkgca.RSAModulusPermitted
	// KeyFromPublic returns the Key of a public key.
	KeyFromPublic = pkgca.KeyFromPublic
	// LUKS2Identifiers returns the LUKS2 header values pkg/luks implements.
	LUKS2Identifiers = pkgca.LUKS2Identifiers
	// FormatIdentifiers returns the format values go-xkms implements: the
	// LUKS2 header values and the ocicrypt layer ciphers.
	FormatIdentifiers = pkgca.FormatIdentifiers
)

// Errors.
var (
	ErrNoAllowedAlgorithm = pkgca.ErrNoAllowedAlgorithm
	ErrAlgorithmRetired   = pkgca.ErrAlgorithmRetired
	ErrUnknownAlgorithm   = pkgca.ErrUnknownAlgorithm
	ErrMalformedName      = pkgca.ErrMalformedName
	ErrNoRegistryMapping  = pkgca.ErrNoRegistryMapping
	ErrUnknownUse         = pkgca.ErrUnknownUse
	ErrInvalidPolicy      = pkgca.ErrInvalidPolicy
	ErrInvalidKey         = pkgca.ErrInvalidKey
	ErrFormatDefault      = pkgca.ErrFormatDefault
)
