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
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/types"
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
	// runs with: Allowed judges a name that uses an RSA key on the call's
	// key, or, with no key, at the smallest modulus go-xkms accepts
	// (2048); RSAModulusPermitted judges a key on its own. Zero means none.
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
// a name of its use's kinds, and minimums and classes are in range. A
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
		if len(up.Use.Kinds()) == 0 && (up.MinStrength != 0 || up.MinRSAModulus != 0 ||
			up.MinHashOutput != 0 || up.RequiredClass != ClassNone) {
			// A LUKS2 header value is no name of the identifier table:
			// nothing here could rate it against a minimum or a class.
			return fmt.Errorf("%w: use %s takes no name, so no minimum or class", ErrInvalidPolicy, up.Use)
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
// use under the key, nil for a call that names no key. The name's
// strength is bounded by the key's (keyBits, used when key is not nil)
// and an RSA name's modulus is the key's. A nil use policy permits
// everything.
func (up *UsePolicy) permits(kind Kind, name Name, key *Key, keyBits int) bool {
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
		if key != nil {
			bits = min(bits, keyBits)
			if key.Algorithm == Name(types.AlgorithmRSA) {
				bits, err = rsaKeyedStrength(kind, name, keyBits)
			}
		}
		if err != nil || bits < up.MinStrength {
			return false
		}
	}
	if up.MinRSAModulus > 0 && usesRSA(kind, name) {
		modulus := minRSAModulus
		if key != nil {
			modulus = key.Bits
		}
		if modulus < up.MinRSAModulus {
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

// permitsFormat reports whether the use policy lets the format's own
// default of the use into new use. That default is no name of the
// identifier table, so an Allowed list, which names only such names,
// leaves it out; the minimums and the class apply to its rating
// (useInfo). A nil use policy permits it.
func (up *UsePolicy) permitsFormat(u Use) bool {
	if up == nil {
		return true
	}
	info := useIndex[u]
	if len(up.Allowed) > 0 {
		return false
	}
	if up.MinStrength > 0 && info.formatStrength < up.MinStrength {
		return false
	}
	if up.MinHashOutput > 0 && info.formatHashOutput > 0 && info.formatHashOutput < up.MinHashOutput {
		return false
	}
	return up.RequiredClass == ClassNone || up.RequiredClass == info.formatClass
}

// rsaKeyedStrength rates a name of the kind under an RSA key of keyBits
// strength. A name that uses the RSA key is rated by the key and not at
// the smallest modulus (an RSA signature by the weaker of the key and its
// digest's collision resistance); a name that does not is bounded by it.
func rsaKeyedStrength(kind Kind, name Name, keyBits int) (int, error) {
	if !usesRSA(kind, name) || strings.Contains(string(name), hybridSeparator) {
		bits, err := Strength(kind, name)
		return min(bits, keyBits), err
	}
	if _, err := Strength(kind, name); err != nil {
		return 0, err
	}
	if out, ok := HashOutput(kind, name); ok && kind == KindSignature {
		return min(keyBits, out/2), nil
	}
	return keyBits, nil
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
// the call's key, or nil for a call that names no key: a name outside its
// Names is not allowed, nor a name that uses an RSA key under another
// key, nor, for a use whose default is the key's algorithm
// (DefaultFromKey), a name that signs with another algorithm than the
// key's; the policies' minimums apply to the key's own
// parameters (Key.Strength, its RSA modulus), not only to the name. A key
// that cannot be rated is an error wrapping ErrInvalidKey or
// ErrUnknownAlgorithm. A nil policy limits nothing. Both policies are
// validated first: an invalid one (a use listed twice, an unknown class)
// is an error wrapping ErrInvalidPolicy or the name's parse error, never
// a set computed from part of it.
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
	var keyBits int
	if key != nil {
		bits, err := key.Strength()
		if err != nil {
			return nil, err
		}
		keyBits = bits
	}
	op, tn := operator.forUse(use), tenant.forUse(use)
	out := make(Set)
	for name := range supported {
		kind, err := use.KindOf(name)
		if err != nil {
			continue
		}
		if !op.permits(kind, name, key, keyBits) || !tn.permits(kind, name, key, keyBits) {
			continue
		}
		if key != nil && !key.canUse(use, kind, name) {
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
// the set. A use whose default is the format's own value
// (DefaultFromFormat) returns ErrFormatDefault when the operator and
// tenant policies, the ones allowed was computed under, permit that value:
// the caller takes Use.FormatDefault. When one of them leaves it out (an
// Allowed list, which cannot name it, a minimum or a class it misses), the
// use takes the strongest allowed name as any other does. A use whose
// default is the key's algorithm (DefaultFromKey) takes the strongest
// name of an allowed set computed under that key. An invalid policy is an
// error, as in Allowed.
func Choose(use Use, allowed Set, operator, tenant *Policy) (Name, error) {
	if _, err := ParseUse(string(use)); err != nil {
		return "", err
	}
	if err := operator.Validate(); err != nil {
		return "", fmt.Errorf("operator policy: %w", err)
	}
	if err := tenant.Validate(); err != nil {
		return "", fmt.Errorf("tenant policy: %w", err)
	}
	if use.DefaultSource() == DefaultFromFormat &&
		operator.forUse(use).permitsFormat(use) && tenant.forUse(use).permitsFormat(use) {
		return "", fmt.Errorf("%w: use %s: %q", ErrFormatDefault, use, use.FormatDefault())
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
