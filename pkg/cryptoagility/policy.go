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
	"errors"
	"fmt"
	"slices"
	"time"
)

// ErrInvalidPolicy is returned for a policy whose shape is wrong: a use
// listed twice, a negative strength or an unknown class.
var ErrInvalidPolicy = errors.New("cryptoagility: invalid policy")

// Policy is an operator or tenant policy of contract §4: per use, the
// names allowed, the minimum strength, the class required and the names
// retired (§6). The same shape serves both; a tenant policy can only
// narrow, because Allowed applies the operator's and the tenant's in
// turn. A nil Policy, and a use the policy does not list, limit nothing.
type Policy struct {
	Uses []UsePolicy `json:"uses,omitempty"`
}

// UsePolicy limits one use.
type UsePolicy struct {
	Use Use `json:"use"`
	// Allowed is the allow-list; empty means every supported name.
	Allowed []Name `json:"allowed,omitempty"`
	// MinStrength is the minimum security strength in bits, of the name
	// with the call's key (StrengthWith); zero means none.
	MinStrength int `json:"min_strength,omitempty"`
	// MinRSAModulus is the minimum RSA modulus in bits of a name that uses
	// an RSA key (RSAModulus), checked against the call's key; zero means
	// none. Names that use no RSA key are not limited by it.
	MinRSAModulus int `json:"min_rsa_modulus,omitempty"`
	// MinHashOutput is the minimum output length in bits of the hash a
	// name carries (HashOutput); zero means none. Names without a hash of
	// their own are not limited by it.
	MinHashOutput int `json:"min_hash_output,omitempty"`
	// RequiredClass is the class every name must have; ClassNone means
	// any class.
	RequiredClass Class `json:"required_class,omitempty"`
	// Retired names are out of new use, even when Allowed lists them.
	Retired []Retirement `json:"retired,omitempty"`
}

// Retirement retires a name from new use (contract §6). VerifyUntil is
// the end of its grace period for verification; zero means verification
// stops with use.
type Retirement struct {
	Name        Name      `json:"name"`
	VerifyUntil time.Time `json:"verify_until,omitzero"`
}

// Validate checks that every use is known and listed once, every name is
// a name of its use's kinds, and minima and classes are in range. A nil
// policy is valid.
func (p *Policy) Validate() error {
	if p == nil {
		return nil
	}
	seen := make(map[Use]bool, len(p.Uses))
	for _, up := range p.Uses {
		if _, err := ParseUse(string(up.Use)); err != nil {
			return err
		}
		if seen[up.Use] {
			return fmt.Errorf("%w: use %s listed twice", ErrInvalidPolicy, up.Use)
		}
		seen[up.Use] = true
		if up.MinStrength < 0 || up.MinRSAModulus < 0 || up.MinHashOutput < 0 {
			return fmt.Errorf("%w: use %s: negative minimum", ErrInvalidPolicy, up.Use)
		}
		if up.RequiredClass < ClassNone || up.RequiredClass > ClassHybrid {
			return fmt.Errorf("%w: use %s: class %s", ErrInvalidPolicy, up.Use, up.RequiredClass)
		}
		for _, n := range up.Allowed {
			if _, err := up.Use.KindOf(n); err != nil {
				return err
			}
		}
		for _, r := range up.Retired {
			if _, err := up.Use.KindOf(r.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// forUse returns the policy of a use, nil when the policy lists none.
func (p *Policy) forUse(u Use) *UsePolicy {
	if p == nil {
		return nil
	}
	for i := range p.Uses {
		if p.Uses[i].Use == u {
			return &p.Uses[i]
		}
	}
	return nil
}

// permits reports whether the use policy lets a name of the kind, used
// with the key, into new use. A nil use policy permits everything.
func (up *UsePolicy) permits(kind Kind, name Name, key *Key) bool {
	if up == nil {
		return true
	}
	for _, r := range up.Retired {
		if r.Name == name {
			return false
		}
	}
	if len(up.Allowed) > 0 && !slices.Contains(up.Allowed, name) {
		return false
	}
	if up.MinStrength > 0 {
		bits, err := StrengthWith(kind, name, key)
		if err != nil || bits < up.MinStrength {
			return false
		}
	}
	if up.MinRSAModulus > 0 {
		if bits, ok := RSAModulus(kind, name, key); ok && bits < up.MinRSAModulus {
			return false
		}
	}
	if up.MinHashOutput > 0 {
		if bits, ok := HashOutput(kind, name); ok && bits < up.MinHashOutput {
			return false
		}
	}
	if up.RequiredClass != ClassNone {
		class, err := ClassOf(kind, name)
		if err != nil || class != up.RequiredClass {
			return false
		}
	}
	return true
}

// Allowed returns the allowed set of a call for a use (contract §4): the
// supported names that are names of the use's kinds, filtered by the
// operator policy, then by the tenant policy, then by the key's own
// algorithm. supported is what the build and its backends report. key is
// the call's key, or the key it creates: its names filter the set, and its
// curve, modulus or AES size is what the minima are checked against. With
// a nil key, or one that does not give a size, a name that leaves a size
// open is held to the smallest size go-xkms accepts for it. A nil policy
// limits nothing.
//
// Both policies are validated first (Policy.Validate): a policy a store
// would refuse at write, such as a negative minimum or a use listed twice,
// is refused here too, never read as a narrower or wider set.
func Allowed(use Use, supported Set, operator, tenant *Policy, key *Key) (Set, error) {
	if _, err := ParseUse(string(use)); err != nil {
		return nil, err
	}
	if err := operator.Validate(); err != nil {
		return nil, fmt.Errorf("operator policy: %w", err)
	}
	if err := tenant.Validate(); err != nil {
		return nil, fmt.Errorf("tenant policy: %w", err)
	}
	op, tn := operator.forUse(use), tenant.forUse(use)
	out := make(Set)
	for name := range supported {
		kind, err := use.KindOf(name)
		if err != nil {
			continue
		}
		if !op.permits(kind, name, key) || !tn.permits(kind, name, key) {
			continue
		}
		if key != nil && key.Names != nil && !key.Names.Contains(name) {
			continue
		}
		out[name] = struct{}{}
	}
	return out, nil
}

// Choose returns the name a use takes when no offer states a preference
// (contract §4): the first default of the use in the allowed set, else the
// strongest allowed name, ties broken by the lower name. With nothing
// allowed it returns ErrNoAllowedAlgorithm, never a weaker choice outside
// the set.
func Choose(use Use, allowed Set) (Name, error) {
	if _, err := ParseUse(string(use)); err != nil {
		return "", err
	}
	for _, d := range use.Defaults() {
		if allowed.Contains(d) {
			return d, nil
		}
	}
	var best Name
	bestBits := -1
	for name := range allowed {
		kind, err := use.KindOf(name)
		if err != nil {
			continue
		}
		bits, err := Strength(kind, name)
		if err != nil {
			continue
		}
		if bits > bestBits || (bits == bestBits && name < best) {
			best, bestBits = name, bits
		}
	}
	if bestBits < 0 {
		return "", fmt.Errorf("%w: use %s", ErrNoAllowedAlgorithm, use)
	}
	return best, nil
}
