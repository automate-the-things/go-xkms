// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package dispersal

import (
	"crypto/ecdh"
	"crypto/hpke"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// hpkeSuite is a crypto-agility suite instantiated in crypto/hpke.
type hpkeSuite struct {
	kem  hpke.KEM
	kdf  hpke.KDF
	aead hpke.AEAD
}

const (
	dhkemP256   = cryptoagility.Name("DHKEM-" + string(types.CurveP256))
	dhkemP384   = cryptoagility.Name("DHKEM-" + string(types.CurveP384))
	dhkemP521   = cryptoagility.Name("DHKEM-" + string(types.CurveP521))
	dhkemX25519 = cryptoagility.Name("DHKEM-" + string(types.CurveX25519))
	mlkem768    = cryptoagility.Name(types.QuantumAlgorithmMLKEM768)
	mlkem1024   = cryptoagility.Name(types.QuantumAlgorithmMLKEM1024)
)

// newHPKESuite maps s onto crypto/hpke, refusing any KEM, KDF or AEAD HPKE
// does not define: crypto-agility also parses ML-KEM-512, hybrid pairs HPKE
// has no KEM for and the HKDF-SHA3 KDFs, none of which HPKE (RFC 9180 and
// the ML-KEM KEMs of crypto/hpke) defines. A pure ML-KEM suite takes a
// [PostQuantumManifestKey].
func newHPKESuite(s cryptoagility.Suite) (hpkeSuite, error) {
	var out hpkeSuite
	switch {
	case s.Hybrid():
		switch [2]cryptoagility.Name{s.KEM, s.PostQuantumKEM} {
		case [2]cryptoagility.Name{dhkemX25519, mlkem768}:
			out.kem = hpke.MLKEM768X25519()
		case [2]cryptoagility.Name{dhkemP256, mlkem768}:
			out.kem = hpke.MLKEM768P256()
		case [2]cryptoagility.Name{dhkemP384, mlkem1024}:
			out.kem = hpke.MLKEM1024P384()
		}
	default:
		switch s.KEM {
		case dhkemP256:
			out.kem = hpke.DHKEM(ecdh.P256())
		case dhkemP384:
			out.kem = hpke.DHKEM(ecdh.P384())
		case dhkemP521:
			out.kem = hpke.DHKEM(ecdh.P521())
		case dhkemX25519:
			out.kem = hpke.DHKEM(ecdh.X25519())
		case mlkem768:
			out.kem = hpke.MLKEM768()
		case mlkem1024:
			out.kem = hpke.MLKEM1024()
		}
	}
	if out.kem == nil {
		return hpkeSuite{}, fmt.Errorf("%w: KEM of %q", ErrUnsupportedSuite, s)
	}
	switch s.KDF {
	case types.HashSHA256:
		out.kdf = hpke.HKDFSHA256()
	case types.HashSHA384:
		out.kdf = hpke.HKDFSHA384()
	case types.HashSHA512:
		out.kdf = hpke.HKDFSHA512()
	default:
		return hpkeSuite{}, fmt.Errorf("%w: KDF of %q", ErrUnsupportedSuite, s)
	}
	switch s.AEAD {
	case types.AEADAES128GCM:
		out.aead = hpke.AES128GCM()
	case types.AEADAES256GCM:
		out.aead = hpke.AES256GCM()
	case types.AEADChaCha20Poly1305:
		out.aead = hpke.ChaCha20Poly1305()
	default:
		return hpkeSuite{}, fmt.Errorf("%w: AEAD of %q", ErrUnsupportedSuite, s)
	}
	return out, nil
}
