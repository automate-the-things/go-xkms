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
// listed twice, a minimum out of range or an unknown class.
var ErrInvalidPolicy = errors.New("cryptoagility: invalid policy")

// MaxPolicyBits is the largest minimum a policy may set, in bits, for its
// strength, RSA modulus and hash output alike. Every transport carries
// values up to it unchanged; a larger one is refused, never narrowed.
const MaxPolicyBits = 1 << 16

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
	// MinStrength is the minimum security strength in bits (Strength);
	// zero means none.
	MinStrength int `json:"min_strength,omitempty"`
	// MinRSAModulus is the minimum RSA modulus in bits of a key the use
	// runs with (RSAModulusPermitted); zero means none. An RSA name
	// leaves the modulus open, so this is judged on the key, not the name.
	MinRSAModulus int `json:"min_rsa_modulus,omitempty"`
	// MinHashOutput is the minimum hash output in bits of a name that
	// names a hash (HashOutput); zero means none. A name without a hash
	// (Ed25519, ML-DSA, an AEAD) is not limited by it.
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
// a name of its use's kinds, and strengths and classes are in range. A
// nil policy is valid.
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
		for _, m := range []struct {
			what string
			bits int
		}{{"strength", up.MinStrength}, {"RSA modulus", up.MinRSAModulus}, {"hash output", up.MinHashOutput}} {
			if m.bits < 0 || m.bits > MaxPolicyBits {
				return fmt.Errorf("%w: use %s: minimum %s %d is outside 0 to %d", ErrInvalidPolicy, up.Use, m.what, m.bits, MaxPolicyBits)
			}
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

// permits reports whether the use policy lets a name of the kind into new
// use. A nil use policy permits everything.
func (up *UsePolicy) permits(kind Kind, name Name) bool {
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
		bits, err := Strength(kind, name)
		if err != nil || bits < up.MinStrength {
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

// RSAModulusPermitted reports whether an RSA key of modulus bits may be
// used for the use under the operator and tenant policies: whether it meets
// the minimum RSA modulus of each (contract §4). A nil policy, or one that
// does not list the use, sets no minimum.
func RSAModulusPermitted(use Use, bits int, operator, tenant *Policy) (bool, error) {
	if _, err := ParseUse(string(use)); err != nil {
		return false, err
	}
	for _, up := range []*UsePolicy{operator.forUse(use), tenant.forUse(use)} {
		if up != nil && bits < up.MinRSAModulus {
			return false, nil
		}
	}
	return true, nil
}

// Allowed returns the allowed set of a call for a use (contract §4): the
// supported names that are names of the use's kinds, filtered by the
// operator policy, then by the tenant policy, then by the key's own
// algorithm. supported is what the build and its backends report. key is
// the set of names the call's key can be used with, or nil for a call
// that names no key. A nil policy limits nothing.
func Allowed(use Use, supported Set, operator, tenant *Policy, key Set) (Set, error) {
	if _, err := ParseUse(string(use)); err != nil {
		return nil, err
	}
	op, tn := operator.forUse(use), tenant.forUse(use)
	out := make(Set)
	for name := range supported {
		kind, err := use.KindOf(name)
		if err != nil {
			continue
		}
		if !op.permits(kind, name) || !tn.permits(kind, name) {
			continue
		}
		if key != nil && !key.Contains(name) {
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
