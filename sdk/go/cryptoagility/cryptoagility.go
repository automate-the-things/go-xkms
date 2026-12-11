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
// names, negotiation, and the registry mapping table. The implementation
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
)

// Errors.
var (
	ErrNoAllowedAlgorithm = pkgca.ErrNoAllowedAlgorithm
	ErrAlgorithmRetired   = pkgca.ErrAlgorithmRetired
	ErrUnknownAlgorithm   = pkgca.ErrUnknownAlgorithm
	ErrMalformedName      = pkgca.ErrMalformedName
	ErrNoRegistryMapping  = pkgca.ErrNoRegistryMapping
)
