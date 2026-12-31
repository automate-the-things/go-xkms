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
	"time"
)

// ListsUse reports whether the operator or the tenant policy limits a
// use. A caller that cannot name its algorithm only needs one when this
// is true.
func ListsUse(use Use, operator, tenant *Policy) bool {
	return operator.forUse(use) != nil || tenant.forUse(use) != nil
}

// Permit checks one name for new use under the operator policy, then the
// tenant policy (contract §4, §5): sign, encrypt and wrap. It returns nil
// when neither policy lists the use, and ErrNoAllowedAlgorithm when a
// policy that lists it does not permit the name, retired names included.
// A name the use does not know, the empty name too, is outside every
// policy that lists the use.
//
// A name that is no key exchange is refused for the IPsec key exchange
// also when neither policy lists that use.
func Permit(use Use, name Name, operator, tenant *Policy) error {
	if err := checkExchangeName(use, name); err != nil {
		return err
	}
	for _, p := range []*Policy{operator, tenant} {
		up := p.forUse(use)
		if up == nil {
			continue
		}
		kind, err := use.KindOf(name)
		if err != nil || !up.permits(kind, name, nil, 0) {
			return fmt.Errorf("%w: %s %q is outside the policy", ErrNoAllowedAlgorithm, use, name)
		}
	}
	return nil
}

// PermitVerify checks one name for verification, decryption or unwrap
// under the operator policy, then the tenant policy (contract §5 step 4,
// §6). A name a policy retires verifies until that retirement's
// VerifyUntil, then fails with ErrAlgorithmRetired; a retirement with no
// date stops verification with use. Any other name must be one the
// policy permits, else ErrNoAllowedAlgorithm. The name of an IPsec key
// exchange is checked first, as Permit does: a retirement that still
// verifies admits no name that is no key exchange.
func PermitVerify(use Use, name Name, operator, tenant *Policy, now time.Time) error {
	if err := checkExchangeName(use, name); err != nil {
		return err
	}
	for _, p := range []*Policy{operator, tenant} {
		up := p.forUse(use)
		if up == nil {
			continue
		}
		if r, ok := up.retirement(name); ok {
			if r.VerifyUntil.IsZero() || now.After(r.VerifyUntil) {
				return fmt.Errorf("%w: %s %q", ErrAlgorithmRetired, use, name)
			}
			continue
		}
		kind, err := use.KindOf(name)
		if err != nil || !up.permits(kind, name, nil, 0) {
			return fmt.Errorf("%w: %s %q is outside the policy", ErrNoAllowedAlgorithm, use, name)
		}
	}
	return nil
}

// PermitAny checks a key's creation: the key is refused with
// ErrNoAllowedAlgorithm when a policy lists the use and Permit refuses
// every name the key could be used with. A key for the IPsec key exchange
// needs a name that is a key exchange also when neither policy lists the use.
func PermitAny(use Use, names []Name, operator, tenant *Policy) error {
	if use != UseIPsecKeyExchange && !ListsUse(use, operator, tenant) {
		return nil
	}
	for _, n := range names {
		if Permit(use, n, operator, tenant) == nil {
			return nil
		}
	}
	return fmt.Errorf("%w: %s: no name of the key is inside the policy", ErrNoAllowedAlgorithm, use)
}

// checkExchangeName refuses, with ErrNoAllowedAlgorithm and
// ErrUnknownAlgorithm, a name that is no key exchange for
// UseIPsecKeyExchange. Every other use passes.
func checkExchangeName(use Use, name Name) error {
	if use != UseIPsecKeyExchange {
		return nil
	}
	if _, err := use.KindOf(name); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrNoAllowedAlgorithm, use, err)
	}
	return nil
}

// retirement returns the use policy's retirement of a name.
func (up *UsePolicy) retirement(name Name) (Retirement, bool) {
	for _, r := range up.Retired {
		if r.Name == name {
			return r, true
		}
	}
	return Retirement{}, false
}
