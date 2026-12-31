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

//go:build gcpkms

package gcpkms

import (
	"crypto"
	"crypto/rsa"
	"strings"
)

// The methods below say which RSA signatures the key version makes, so a
// caller such as pkg/signing/dsse picks an algorithm before it uses the key.
// They are asked of an RSA key. checkHash, which Sign asks, judges the hash.

// SignsPKCS1v15 reports a key version whose algorithm fixes PKCS#1 v1.5.
func (s *kmsSigner) SignsPKCS1v15() bool {
	return strings.HasPrefix(s.algorithm.String(), "RSA_SIGN_PKCS1_")
}

// SignsPKCS1v15With reports a key version that signs PKCS#1 v1.5 over a
// digest made with hash.
func (s *kmsSigner) SignsPKCS1v15With(hash crypto.Hash) bool {
	return hash != 0 && s.SignsPKCS1v15() && s.checkHash(hash) == nil
}

// SignsPSSWith reports a key version that signs RSA-PSS over a digest made
// with hash.
func (s *kmsSigner) SignsPSSWith(hash crypto.Hash) bool {
	return hash != 0 && strings.HasPrefix(s.algorithm.String(), "RSA_SIGN_PSS_") &&
		s.checkHash(&rsa.PSSOptions{Hash: hash}) == nil
}
