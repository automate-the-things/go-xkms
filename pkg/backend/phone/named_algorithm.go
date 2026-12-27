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

package phone

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// checkNamedAlgorithm refuses with ErrInvalidResponse a key whose phone
// algorithm is not one attrs name: another ML-DSA parameter set, or another
// family. attrs that name no algorithm take any key, and an algorithm this
// backend does not know is left to checkNamedFamily.
func checkNamedAlgorithm(attrs *types.KeyAttributes, algorithm string) error {
	if attrs.QuantumAttributes != nil || attrs.KeyAlgorithm == x509.MLDSA {
		requested, err := mapAlgorithm(attrs)
		if err != nil {
			return err
		}
		if algorithm != requested {
			return ErrInvalidResponse
		}
		return nil
	}

	family := algorithmAttrMapping[algorithm].keyAlgorithm
	if attrs.KeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		if attrs.SymmetricAlgorithm != "" && family != x509.UnknownPublicKeyAlgorithm {
			return ErrInvalidResponse
		}
		return nil
	}
	if family != x509.UnknownPublicKeyAlgorithm && family != attrs.KeyAlgorithm {
		return ErrInvalidResponse
	}
	if _, symmetric := phoneAlgorithmToSymmetric[algorithm]; symmetric && attrs.SymmetricAlgorithm == "" {
		return ErrInvalidResponse
	}
	return nil
}

// checkNamedFamily refuses with ErrInvalidResponse a public key of another
// family than the one attrs name, whatever the phone calls its algorithm.
func checkNamedFamily(attrs *types.KeyAttributes, pub crypto.PublicKey) error {
	var family x509.PublicKeyAlgorithm
	switch pub.(type) {
	case *ecdsa.PublicKey:
		family = x509.ECDSA
	case ed25519.PublicKey:
		family = x509.Ed25519
	case *mldsa.PublicKey:
		family = x509.MLDSA
	case *rsa.PublicKey:
		family = x509.RSA
	default:
		return nil
	}
	if attrs.KeyAlgorithm != x509.UnknownPublicKeyAlgorithm && attrs.KeyAlgorithm != family {
		return ErrInvalidResponse
	}
	return nil
}
