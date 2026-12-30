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

package signing

import (
	"crypto"
	"crypto/mldsa"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// maxMLDSAContext is the length in bytes FIPS 204 limits a context string to.
const maxMLDSAContext = 255

// MLDSAPublicKey returns pub as a crypto/mldsa public key. pub is a
// *mldsa.PublicKey, or a backend's own key type with the method
// MLDSA() (*mldsa.PublicKey, error). A nil key is refused with
// ErrPublicKeyRequired and every other key type with ErrUnsupportedAlgorithm.
func MLDSAPublicKey(pub crypto.PublicKey) (*mldsa.PublicKey, error) {
	var key *mldsa.PublicKey
	switch p := pub.(type) {
	case nil:
	case *mldsa.PublicKey:
		key = p
	case mldsaPublicKey:
		k, err := p.MLDSA()
		if err != nil {
			return nil, &errs.Joined{Lead: ErrUnsupportedAlgorithm, Cause: err}
		}
		key = k
	default:
		return nil, &errs.Detail{Err: ErrUnsupportedAlgorithm, Detail: fmt.Sprintf("%T is not an ML-DSA public key", pub)}
	}
	if key == nil {
		return nil, ErrPublicKeyRequired
	}
	return key, nil
}

// VerifyMLDSA checks sig, a pure ML-DSA signature (FIPS 204) over the whole
// message under the context string context, which may be empty. pub is any key
// MLDSAPublicKey takes. A context over 255 bytes is refused with
// ErrInvalidSignerOpts.
func VerifyMLDSA(pub crypto.PublicKey, message, sig []byte, context string) error {
	key, err := MLDSAPublicKey(pub)
	if err != nil {
		return err
	}
	if err := checkMLDSAContext(context); err != nil {
		return err
	}
	if len(sig) == 0 {
		return ErrSignatureRequired
	}
	if err := mldsa.Verify(key, message, sig, &mldsa.Options{Context: context}); err != nil {
		return &errs.Joined{Lead: ErrVerificationFailed, Cause: err}
	}
	return nil
}

// checkMLDSAContext refuses a context string longer than FIPS 204 allows.
func checkMLDSAContext(context string) error {
	if len(context) > maxMLDSAContext {
		return &errs.Detail{
			Err:    ErrInvalidSignerOpts,
			Detail: fmt.Sprintf("the ML-DSA context has %d bytes, at most %d are allowed", len(context), maxMLDSAContext),
		}
	}
	return nil
}
