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

package image

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ecdsaSignatures names the ECDSA signature over each digest pkg/image
// signs or verifies.
var ecdsaSignatures = map[crypto.Hash]cryptoagility.Name{
	crypto.SHA256: cryptoagility.Name(types.SigECDSAWithSHA256),
	crypto.SHA384: cryptoagility.Name(types.SigECDSAWithSHA384),
	crypto.SHA512: cryptoagility.Name(types.SigECDSAWithSHA512),
}

// signatureName names the signature publicKey, a key signatureInput
// accepts, makes over a hash digest.
func signatureName(publicKey crypto.PublicKey, hash crypto.Hash) cryptoagility.Name {
	switch publicKey.(type) {
	case *rsa.PublicKey:
		return cryptoagility.Name(types.SigSHA256WithRSA)
	case ed25519.PublicKey:
		return cryptoagility.Name(types.SigEd25519)
	}
	return ecdsaSignatures[hash]
}

// validatePolicies returns the error of the first invalid policy.
func validatePolicies(policies ...*cryptoagility.Policy) error {
	for _, p := range policies {
		if err := p.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// permitSignature checks an envelope signature name by publicKey against
// each policy (docs/crypto-agility/engineering.md sections 4 to 6). A zero
// verifyAt is a new signature, which every policy must allow; any other is
// the time an existing signature is verified at, when a name a policy
// retired still passes until its VerifyUntil. A nil policy, and one that
// does not list signed documents, limits nothing; an invalid one is an
// error.
func permitSignature(name cryptoagility.Name, publicKey crypto.PublicKey, verifyAt time.Time, policies ...*cryptoagility.Policy) error {
	if err := validatePolicies(policies...); err != nil {
		return err
	}
	const use = cryptoagility.UseSignedDocument
	for _, p := range policies {
		if !cryptoagility.ListsUse(use, p, nil) {
			continue
		}
		if !verifyAt.IsZero() {
			if err := cryptoagility.PermitVerify(use, name, p, nil, verifyAt); err != nil {
				return err
			}
			if cryptoagility.Permit(use, name, p, nil) != nil {
				// Verifiable but not for new use: retired, inside its
				// grace period, which no other limit of p shortens.
				continue
			}
		}
		// The minimums judge the key itself, not only the name.
		key, err := cryptoagility.KeyFromPublic(publicKey)
		if err != nil {
			return &errs.Joined{Lead: cryptoagility.ErrNoAllowedAlgorithm, Cause: err}
		}
		allowed, err := cryptoagility.Allowed(use, cryptoagility.NewSet(name), p, nil, key)
		if err != nil {
			return &errs.Joined{Lead: cryptoagility.ErrNoAllowedAlgorithm, Cause: err}
		}
		if !allowed.Contains(name) {
			return &errs.Detail{Err: cryptoagility.ErrNoAllowedAlgorithm, Detail: string(use) + " " + string(name) + " with the signer's key"}
		}
	}
	return nil
}
