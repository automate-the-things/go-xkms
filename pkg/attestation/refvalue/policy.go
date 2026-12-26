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

package refvalue

import (
	"crypto"
	"strconv"
	"time"

	"github.com/veraison/go-cose"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// permitSignature checks a CoRIM signature under alg by pub's key against
// each policy (docs/crypto-agility/engineering.md sections 4 to 6). A zero
// verifyAt is a new signature, which every policy must allow; any other is
// the time an existing signature is verified at, when a name a policy
// retired still passes until its VerifyUntil. A nil policy, and one that
// does not list signed documents, limits nothing; an invalid one is an
// error.
func permitSignature(alg cose.Algorithm, pub crypto.PublicKey, verifyAt time.Time, policies ...*cryptoagility.Policy) error {
	for _, p := range policies {
		if err := p.Validate(); err != nil {
			return err
		}
	}
	const use = cryptoagility.UseSignedDocument
	for _, p := range policies {
		if !cryptoagility.ListsUse(use, p, nil) {
			continue
		}
		name, err := cryptoagility.FromRegistry(cryptoagility.RegistryCOSE, cryptoagility.KindSignature, strconv.FormatInt(int64(alg), 10))
		if err != nil {
			return &errs.Joined{Lead: cryptoagility.ErrNoAllowedAlgorithm, Cause: err}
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
		key, err := cryptoagility.KeyFromPublic(pub)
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

// signatureAlgorithm returns the algorithm the protected header of a
// COSE_Sign1 message names, the one its signature is verified under.
func signatureAlgorithm(data []byte) (cose.Algorithm, error) {
	msg := cose.NewSign1Message()
	if err := msg.UnmarshalCBOR(data); err != nil {
		return 0, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	alg, err := msg.Headers.Protected.Algorithm()
	if err != nil {
		return 0, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	return alg, nil
}
