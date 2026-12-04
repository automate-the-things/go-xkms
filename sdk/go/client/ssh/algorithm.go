// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package ssh

import (
	"crypto/fips140"
	"errors"
	"io"
	"slices"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// backendAlgorithmRefusals are the sentinels a backend returns when it
// cannot sign with a requested algorithm. Backends built behind a tag add
// their own sentinel from a file with the same tag.
var backendAlgorithmRefusals = []error{backend.ErrInvalidAlgorithm}

// isBackendAlgorithmRefusal reports whether err is a backend's refusal of
// the requested signature algorithm.
func isBackendAlgorithmRefusal(err error) bool {
	for _, sentinel := range backendAlgorithmRefusals {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

// signatureAlgorithms returns the signature algorithms a key of pub's type
// can produce. A certificate signs with its underlying key's algorithms.
func signatureAlgorithms(pub gossh.PublicKey) []string {
	if cert, ok := pub.(*gossh.Certificate); ok {
		pub = cert.Key
	}
	if pub.Type() == gossh.KeyAlgoRSA {
		return []string{gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSA}
	}
	return []string{pub.Type()}
}

// CheckSignatureAlgorithm returns *UnsupportedSignatureAlgorithmError when
// algorithm is set and a key of pub's type cannot sign with it. An empty
// algorithm selects the key's default and is always accepted.
func CheckSignatureAlgorithm(pub gossh.PublicKey, algorithm string) error {
	if algorithm == "" {
		return nil
	}
	// ssh-rsa signs over SHA-1, which the FIPS 140-3 module refuses and the
	// weak-hash policy (crypto.allow_weak_hashes) refuses by default; refuse
	// it as an algorithm the key cannot honour before any signer is asked.
	weakRefused := algorithm == gossh.KeyAlgoRSA && (fips140.Enabled() || !types.AllowWeakHashes())
	if pub == nil || weakRefused || !slices.Contains(signatureAlgorithms(pub), algorithm) {
		keyType := ""
		if pub != nil {
			keyType = pub.Type()
		}
		return &UnsupportedSignatureAlgorithmError{Algorithm: algorithm, KeyType: keyType}
	}
	return nil
}

// DefaultRSASignatureAlgorithm is the signature algorithm an RSA key signs
// with when a request names none.
const DefaultRSASignatureAlgorithm = gossh.KeyAlgoRSASHA512

// SignWithAlgorithm signs data with signer using algorithm, or the key's
// default algorithm when algorithm is empty (DefaultRSASignatureAlgorithm for
// an RSA key). An algorithm the key or signer
// cannot use returns *UnsupportedSignatureAlgorithmError; it never falls
// back to the default.
func SignWithAlgorithm(signer gossh.Signer, rand io.Reader, data []byte, algorithm string) (*gossh.Signature, error) {
	pub := signer.PublicKey()
	if algorithm == "" {
		// An omitted algorithm on an RSA key signs with the defined
		// default, rsa-sha2-512: ssh-rsa over SHA-1 is used only when a
		// request names it (and the weak-hash policy permits it).
		if pub == nil || (pub.Type() != gossh.KeyAlgoRSA && pub.Type() != gossh.CertAlgoRSAv01) {
			return signer.Sign(rand, data)
		}
		algorithm = DefaultRSASignatureAlgorithm
	}
	if err := CheckSignatureAlgorithm(pub, algorithm); err != nil {
		return nil, err
	}
	unsupported := &UnsupportedSignatureAlgorithmError{Algorithm: algorithm, KeyType: pub.Type()}
	as, ok := signer.(gossh.AlgorithmSigner)
	if !ok {
		return nil, unsupported
	}
	if ms, ok := signer.(gossh.MultiAlgorithmSigner); ok && !slices.Contains(ms.Algorithms(), algorithm) {
		return nil, unsupported
	}
	sig, err := as.SignWithAlgorithm(rand, data, algorithm)
	if err != nil {
		if isBackendAlgorithmRefusal(err) {
			unsupported.Err = err
			return nil, unsupported
		}
		return nil, err
	}
	if sig.Format != algorithm {
		return nil, unsupported
	}
	return sig, nil
}

// checkRemoteSignature refuses a remote signature whose format differs from
// a nonempty requested algorithm.
func checkRemoteSignature(pub gossh.PublicKey, data []byte, algorithm string, sig *gossh.Signature) (*gossh.Signature, error) {
	if algorithm != "" && sig.Format != algorithm {
		return nil, &UnsupportedSignatureAlgorithmError{Algorithm: algorithm, KeyType: pub.Type()}
	}
	// The signer signs by name; a key replaced under that name signs with
	// another key, so bind the result to the public key cached at
	// construction.
	if err := pub.Verify(data, sig); err != nil {
		return nil, &ProtocolError{Message: "signature does not verify against the signer's public key", Err: err}
	}
	return sig, nil
}
