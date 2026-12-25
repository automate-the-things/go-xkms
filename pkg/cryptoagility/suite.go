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

const (
	suiteSeparator  = "/"
	hybridSeparator = "+"
	dhkemPrefix     = "DHKEM-"
	hkdfPrefix      = "HKDF-"
)

// dhkemCurves are the curves a DHKEM suite names: the ECDH curves of
// RFC 9180 that the identifier table holds.
var dhkemCurves = map[types.EllipticCurve]bool{
	types.CurveP256:   true,
	types.CurveP384:   true,
	types.CurveP521:   true,
	types.CurveX25519: true,
}

// mlkemNames are the ML-KEM key algorithms a suite may name as its KEM.
var mlkemNames = map[Name]bool{
	Name(types.QuantumAlgorithmMLKEM512):  true,
	Name(types.QuantumAlgorithmMLKEM768):  true,
	Name(types.QuantumAlgorithmMLKEM1024): true,
}

func malformed(kind, s string) error {
	return fmt.Errorf("%w: %s %q", ErrMalformedName, kind, s)
}

// Suite is a key-encapsulation suite "<KEM>/<KDF>/<AEAD>" (contract §1;
// HPKE, RFC 9180, base mode). The KEM is "DHKEM-<curve>" or an ML-KEM
// name; a hybrid KEM is "DHKEM-<curve>+ML-KEM-<n>", classical first.
type Suite struct {
	// KEM is the KEM, or the classical half of a hybrid KEM.
	KEM Name
	// PostQuantumKEM is the ML-KEM half of a hybrid KEM, empty otherwise.
	PostQuantumKEM Name
	// KDF is the hash of the HKDF.
	KDF types.HashName
	// AEAD is the AEAD.
	AEAD types.AEADAlgorithm
}

// ParseSuite parses a suite name, matched exactly.
func ParseSuite(s string) (Suite, error) {
	parts := strings.Split(s, suiteSeparator)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Suite{}, malformed("suite", s)
	}
	var suite Suite
	kems := strings.Split(parts[0], hybridSeparator)
	switch len(kems) {
	case 1:
		if err := checkKEM(kems[0], false); err != nil {
			return Suite{}, err
		}
		suite.KEM = Name(kems[0])
	case 2:
		if !strings.HasPrefix(kems[0], dhkemPrefix) || !mlkemNames[Name(kems[1])] {
			return Suite{}, malformed("hybrid KEM", parts[0])
		}
		if err := checkKEM(kems[0], true); err != nil {
			return Suite{}, err
		}
		suite.KEM, suite.PostQuantumKEM = Name(kems[0]), Name(kems[1])
	default:
		return Suite{}, malformed("suite KEM", parts[0])
	}
	hash, ok := strings.CutPrefix(parts[1], hkdfPrefix)
	if !ok {
		return Suite{}, malformed("suite KDF", parts[1])
	}
	if _, err := Lookup(KindHash, Name(hash)); err != nil {
		return Suite{}, err
	}
	suite.KDF = types.HashName(hash)
	if _, err := Lookup(KindAEAD, Name(parts[2])); err != nil {
		return Suite{}, err
	}
	suite.AEAD = types.AEADAlgorithm(parts[2])
	return suite, nil
}

// checkKEM accepts "DHKEM-<curve>" and, unless classicalOnly, an ML-KEM
// name.
func checkKEM(kem string, classicalOnly bool) error {
	if curve, ok := strings.CutPrefix(kem, dhkemPrefix); ok {
		if !dhkemCurves[types.EllipticCurve(curve)] {
			return fmt.Errorf("%w: DHKEM curve %q", ErrUnknownAlgorithm, curve)
		}
		return nil
	}
	if !classicalOnly && mlkemNames[Name(kem)] {
		return nil
	}
	if kem == "" {
		return malformed("suite KEM", kem)
	}
	return fmt.Errorf("%w: KEM %q", ErrUnknownAlgorithm, kem)
}

// String prints the suite name.
func (s Suite) String() string {
	kem := string(s.KEM)
	if s.PostQuantumKEM != "" {
		kem += hybridSeparator + string(s.PostQuantumKEM)
	}
	return kem + suiteSeparator + hkdfPrefix + string(s.KDF) + suiteSeparator + string(s.AEAD)
}

// Name returns the suite name.
func (s Suite) Name() Name { return Name(s.String()) }

// Hybrid reports whether the KEM is a classical and ML-KEM pair.
func (s Suite) Hybrid() bool { return s.PostQuantumKEM != "" }

// Class returns the suite's class (contract §2).
func (s Suite) Class() Class {
	switch {
	case s.Hybrid():
		return ClassHybrid
	case mlkemNames[s.KEM]:
		return ClassPostQuantum
	}
	return ClassClassical
}

// OutsideFIPSModule reports whether any part of the suite is implemented
// outside the Go Cryptographic Module (see Identifier.OutsideFIPSModule).
func (s Suite) OutsideFIPSModule() bool {
	for _, p := range []struct {
		kind Kind
		name Name
	}{
		{KindKeyAlgorithm, s.KEM},
		{KindKeyAlgorithm, s.PostQuantumKEM},
		{KindCurve, Name(strings.TrimPrefix(string(s.KEM), dhkemPrefix))},
		{KindHash, Name(s.KDF)},
		{KindAEAD, Name(s.AEAD)},
	} {
		if id, err := Lookup(p.kind, p.name); err == nil && id.OutsideFIPSModule {
			return true
		}
	}
	return false
}

// Hybrid is a hybrid signature pair "<classical>+<ML-DSA>" (contract §1):
// both signatures are made over the same bytes and both are required.
type Hybrid struct {
	// Classical is the classical signature algorithm.
	Classical Name
	// PostQuantum is the ML-DSA signature algorithm.
	PostQuantum Name
}

// ParseHybrid parses a hybrid signature name, classical first.
func ParseHybrid(s string) (Hybrid, error) {
	parts := strings.Split(s, hybridSeparator)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Hybrid{}, malformed("hybrid", s)
	}
	classical, err := Lookup(KindSignature, Name(parts[0]))
	if err != nil {
		return Hybrid{}, err
	}
	pq, err := Lookup(KindSignature, Name(parts[1]))
	if err != nil {
		return Hybrid{}, err
	}
	if classical.Class != ClassClassical || pq.Class != ClassPostQuantum {
		return Hybrid{}, malformed("hybrid", s)
	}
	return Hybrid{Classical: classical.Name, PostQuantum: pq.Name}, nil
}

// String prints the hybrid name.
func (h Hybrid) String() string {
	return string(h.Classical) + hybridSeparator + string(h.PostQuantum)
}

// Name returns the hybrid name.
func (h Hybrid) Name() Name { return Name(h.String()) }
