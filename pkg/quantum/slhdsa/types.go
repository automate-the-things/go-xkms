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

package slhdsa

import circl "github.com/cloudflare/circl/sign/slhdsa"

// ParameterSet names one of the twelve FIPS 205 parameter sets by its
// standard name, for example "SLH-DSA-SHA2-128s". The zero value names none:
// every function that takes a ParameterSet refuses a name outside the list
// below with ErrInvalidParameterSet.
type ParameterSet string

// The FIPS 205 parameter sets. The digits are the security strength in bits.
// The "s" sets have small signatures and sign slowly; the "f" sets sign fast
// and have large signatures.
const (
	SHA2_128s  ParameterSet = "SLH-DSA-SHA2-128s"
	SHA2_128f  ParameterSet = "SLH-DSA-SHA2-128f"
	SHA2_192s  ParameterSet = "SLH-DSA-SHA2-192s"
	SHA2_192f  ParameterSet = "SLH-DSA-SHA2-192f"
	SHA2_256s  ParameterSet = "SLH-DSA-SHA2-256s"
	SHA2_256f  ParameterSet = "SLH-DSA-SHA2-256f"
	SHAKE_128s ParameterSet = "SLH-DSA-SHAKE-128s"
	SHAKE_128f ParameterSet = "SLH-DSA-SHAKE-128f"
	SHAKE_192s ParameterSet = "SLH-DSA-SHAKE-192s"
	SHAKE_192f ParameterSet = "SLH-DSA-SHAKE-192f"
	SHAKE_256s ParameterSet = "SLH-DSA-SHAKE-256s"
	SHAKE_256f ParameterSet = "SLH-DSA-SHAKE-256f"
)

// circlIDs maps each parameter set to CIRCL's identifier for it. CIRCL panics
// on an identifier it does not know, so no other value may reach it.
var circlIDs = map[ParameterSet]circl.ID{
	SHA2_128s:  circl.SHA2_128s,
	SHA2_128f:  circl.SHA2_128f,
	SHA2_192s:  circl.SHA2_192s,
	SHA2_192f:  circl.SHA2_192f,
	SHA2_256s:  circl.SHA2_256s,
	SHA2_256f:  circl.SHA2_256f,
	SHAKE_128s: circl.SHAKE_128s,
	SHAKE_128f: circl.SHAKE_128f,
	SHAKE_192s: circl.SHAKE_192s,
	SHAKE_192f: circl.SHAKE_192f,
	SHAKE_256s: circl.SHAKE_256s,
	SHAKE_256f: circl.SHAKE_256f,
}

// String returns the FIPS 205 name of the parameter set.
func (p ParameterSet) String() string { return string(p) }

// PublicKeySize returns the size of an encoded public key in bytes, or 0 for
// an unknown parameter set.
func (p ParameterSet) PublicKeySize() int {
	id, ok := circlIDs[p]
	if !ok {
		return 0
	}
	return id.Scheme().PublicKeySize()
}

// SecretKeySize returns the size of an encoded private key in bytes, or 0 for
// an unknown parameter set.
func (p ParameterSet) SecretKeySize() int {
	id, ok := circlIDs[p]
	if !ok {
		return 0
	}
	return id.Scheme().PrivateKeySize()
}

// SignatureSize returns the size of a signature in bytes, or 0 for an unknown
// parameter set.
func (p ParameterSet) SignatureSize() int {
	id, ok := circlIDs[p]
	if !ok {
		return 0
	}
	return id.Scheme().SignatureSize()
}
