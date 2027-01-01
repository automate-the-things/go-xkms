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
	"strconv"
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

// Policy is an operator or tenant policy of contract §4: a default class
// and, per use, the names allowed, the minimum strength, the class
// required, the names retired (§6), and the class and default set apart
// for that use. The same shape serves both; a tenant policy can only
// narrow, because Allowed applies the operator's and the tenant's in
// turn. A nil Policy, and a use the policy does not list, limit nothing.
type Policy struct {
	// DefaultClass is the class Choose takes a use's default from: the
	// operator's is the deployment's, and the tenant's comes before it.
	// ClassNone sets none; with neither set the class is hybrid. It is a
	// preference and limits nothing: RequiredClass does.
	DefaultClass Class       `json:"default_class,omitempty"`
	Uses         []UsePolicy `json:"uses,omitempty"`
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
	// key and, with no key, leaves the name in (the policy-set check of a
	// tenant allow-list, discovery), since RSA keys that meet it exist;
	// RSAModulusPermitted judges a key on its own. Zero means none.
	MinRSAModulus int `json:"min_rsa_modulus,omitempty"`
	// MinHashOutput is the minimum hash output in bits of a name that
	// names a hash (HashOutput); zero means none. A name without a hash
	// (Ed25519, ML-DSA, an AEAD) is not limited by it.
	MinHashOutput int `json:"min_hash_output,omitempty"`
	// RequiredClass is the class every name must have; ClassNone means
	// any class.
	RequiredClass Class `json:"required_class,omitempty"`
	// Class sets the class of this one use apart from the default class;
	// ClassNone leaves it to the default class. Like DefaultClass it
	// limits nothing.
	Class Class `json:"class,omitempty"`
	// Default is the name that is the use's default within the class that
	// applies, before the use's own (Use.Defaults, Use.FormatDefault);
	// empty means none is set. It allows nothing the policy does not: one
	// outside the allowed set gives way to the strongest allowed name
	// (Choose).
	Default Name `json:"default,omitempty"`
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
// a name of its use's kinds, minimums and classes are in range, and the
// class and the default of one use agree with each other and with the class
// the same policy requires for it. A nil policy is valid.
func (p *Policy) Validate() error {
	if p == nil {
		return nil
	}
	if p.DefaultClass < ClassNone || p.DefaultClass > ClassHybrid {
		return fmt.Errorf("%w: default class %s", ErrInvalidPolicy, p.DefaultClass)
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
		if up.Class < ClassNone || up.Class > ClassHybrid {
			return fmt.Errorf("%w: use %s: class %s", ErrInvalidPolicy, up.Use, up.Class)
		}
		if len(up.Use.Kinds()) == 0 && (up.MinStrength != 0 || up.MinRSAModulus != 0 ||
			up.MinHashOutput != 0 || up.RequiredClass != ClassNone || up.Class != ClassNone) {
			// A use that takes no name has nothing to rate against a
			// minimum or a class.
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
		if err := up.validatePreference(); err != nil {
			return err
		}
	}
	return nil
}

// validatePreference checks the class and the default a policy sets for one
// use: the default is a name of the use's kinds, and neither names another
// class than the policy requires for the use, nor the default another than
// the class set beside it.
func (up *UsePolicy) validatePreference() error {
	if up.Class != ClassNone && up.RequiredClass != ClassNone && up.Class != up.RequiredClass {
		return fmt.Errorf("%w: use %s: class %s, but the policy requires %s", ErrInvalidPolicy, up.Use, up.Class, up.RequiredClass)
	}
	if up.Default == "" {
		return nil
	}
	kind, err := up.Use.KindOf(up.Default)
	if err != nil {
		return err
	}
	class, err := ClassOf(kind, up.Default)
	if err != nil {
		return err
	}
	for _, want := range []Class{up.RequiredClass, up.Class} {
		if want != ClassNone && class != ClassNone && class != want {
			return fmt.Errorf("%w: use %s: default %q is %s, not %s", ErrInvalidPolicy, up.Use, string(up.Default), class, want)
		}
	}
	return nil
}

// defaultClass returns the class the default of a use is taken from
// (contract §4): what the tenant policy sets, for the use and then for
// every use, else what the operator policy sets, in the same order, and
// hybrid where neither sets one.
func defaultClass(use Use, operator, tenant *Policy) Class {
	for _, p := range []*Policy{tenant, operator} {
		if up := p.forUse(use); up != nil && up.Class != ClassNone {
			return up.Class
		}
		if p != nil && p.DefaultClass != ClassNone {
			return p.DefaultClass
		}
	}
	return ClassHybrid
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
// and an RSA name's modulus is the key's. With no key an RSA name is held
// to a minimum strength at what a supported modulus can reach
// (achievableRSAStrength), not at the smallest one, and an ECDSA or AES
// key algorithm name at its strongest curve or size (achievableKeyStrength),
// since a keyed call rates it by its key. A nil use policy
// permits everything.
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
		bits, err := effectiveStrength(kind, name, key, keyBits)
		switch {
		case key == nil && usesRSA(kind, name):
			bits, err = achievableRSAStrength(kind, name)
		case key == nil && kind == KindKeyAlgorithm:
			bits, err = achievableKeyStrength(name)
		case key == nil && kind == KindKeyWrap && anySizeAESWraps[name]:
			bits, err = (&Key{Algorithm: Name(types.AlgorithmAES), Bits: types.AESKeySize256}).Strength()
		}
		if err != nil || bits < up.MinStrength {
			return false
		}
	}
	// The RSA modulus is a parameter of the key, not of the name: a call
	// that names no key (policy-set checks such as policystore.Within,
	// discovery) leaves it to the call that has one, which Allowed judges
	// under its Key and RSAModulusPermitted on its own.
	if up.MinRSAModulus > 0 && key != nil && usesRSA(kind, name) && key.Bits < up.MinRSAModulus {
		return false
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

// effectiveStrength rates a name of the kind under the key, nil for a call
// that names no key: the name's Strength, bounded by the key's (keyBits);
// the key's own algorithm name at the key's strength, so a P-384 ECDSA
// key is rated at 192 bits and not at the weakest curve; and for an RSA key rated by its modulus and the name's digest
// (rsaKeyedStrength). Allowed holds a minimum strength to it and Choose
// ranks by it.
func effectiveStrength(kind Kind, name Name, key *Key, keyBits int) (int, error) {
	if key == nil {
		return Strength(kind, name)
	}
	if key.Algorithm == Name(types.AlgorithmRSA) {
		return rsaKeyedStrength(kind, name, keyBits)
	}
	bits, err := Strength(kind, name)
	if err == nil && kind == KindKeyAlgorithm && name == key.Algorithm {
		// A parameterized key algorithm (ECDSA, AES) is rated at the
		// weakest parameters it covers; the key's own are known.
		return keyBits, nil
	}
	if err == nil && kind == KindKeyWrap && anySizeAESWraps[name] && key.Algorithm == Name(types.AlgorithmAES) {
		// So is an AES wrap that takes any AES key size (AES_KWP,
		// AES_GCM): it runs at the key's size.
		return keyBits, nil
	}
	if err == nil && kind == KindLUKS2Cipher && len(luks2CipherKeyBits[name]) > 1 {
		// AES-XTS splits the volume key into two halves: it is rated
		// at the key size's XTS reading, not at the full key size.
		sizeBits, serr := Strength(KindLUKS2KeySize, Name(strconv.Itoa(key.Bits)))
		if serr != nil {
			return 0, serr
		}
		return min(bits, sizeBits), nil
	}
	return min(bits, keyBits), err
}

// anySizeAESWraps are the key wrap names that run with an AES key of any
// size, rated at the smallest (128 bits) by name and at the key's size
// under an AES key (effectiveStrength), at a 256-bit key for a call that
// names no key (permits), as a parameterized key algorithm is.
var anySizeAESWraps = map[Name]bool{
	Name(types.WrapAESKWP): true,
	Name(types.WrapAESGCM): true,
}

// formatPermitted reports whether the format's own default of a
// DefaultFromFormat use is in the set of the call, so Choose may report
// it (ErrFormatDefault). Every default is a name of the use's
// kinds (a LUKS2 header value, the ocicrypt cipher: FormatIdentifiers),
// judged as any name is: it must be in allowed, the set Allowed computed
// from what is supported, and admitted under both policies (Allowed
// lists, retirements, minimums, class) and the key. With an empty set no
// default is permitted, and Choose returns ErrNoAllowedAlgorithm.
func formatPermitted(use Use, allowed Set, op, tn *UsePolicy, key *Key, keyBits int) bool {
	if use.DefaultSource() != DefaultFromFormat {
		return false
	}
	fd := Name(use.FormatDefault())
	if fd == "" || !allowed.Contains(fd) {
		return false
	}
	_, ok := admits(use, fd, op, tn, key, keyBits)
	return ok
}

// admits reports whether a supported name is in the allowed set of the
// call (Allowed), and its kind: a name of the use's kinds that both use
// policies permit and, under a key, the key can be used with.
func admits(use Use, name Name, op, tn *UsePolicy, key *Key, keyBits int) (Kind, bool) {
	kind, err := use.KindOf(name)
	if err != nil {
		return 0, false
	}
	if !op.permits(kind, name, key, keyBits) || !tn.permits(kind, name, key, keyBits) {
		return 0, false
	}
	if !performs(use, kind, name) {
		return 0, false
	}
	if key != nil && !key.canUse(use, kind, name) {
		return 0, false
	}
	if !signerProduces(use, name, key) {
		return 0, false
	}
	if !formatImplements(use, name) {
		return 0, false
	}
	return kind, true
}

// formatImplements reports whether the format a use's value is written in
// implements the name, so Allowed, Choose and discovery never offer a
// value the format cannot carry. An image layer is encrypted with an
// ocicrypt layer cipher (ocicryptIdentifiers); no layer format go-xkms
// writes declares a registry AEAD, so none is offered for the layer
// cipher, even with the ocicrypt default retired. No other use is
// limited here.
func formatImplements(use Use, name Name) bool {
	if use != UseImageLayerCipher {
		return true
	}
	for _, id := range ocicryptIdentifiers {
		if id.Name == name {
			return true
		}
	}
	return false
}

// signerProduces reports whether the one signer a use's signatures come
// from can produce the name, under key when one is given, so Allowed,
// Choose and discovery never offer a name that signer refuses. The CA
// issuer signs certificates with SHA-256 with RSA (PKCS #1 v1.5), ECDSA
// with SHA-256, SHA-384 or SHA-512, or Ed25519, and under a key with the
// one of them pkg/ca selects for it (issuerSignature). A Kubernetes
// service-account token is signed with RS256, ES256 on P-256, ES384 on
// P-384 or ES512 on P-521 (the algorithms the API server verifies). A
// transparency-log head is signed with Ed25519 or ECDSA P-256 with
// SHA-256 (pkg/ca/tlog: go-qrdb accepts those heads only). No other use
// is limited here.
func signerProduces(use Use, name Name, key *Key) bool {
	// curves maps each name the signer produces to the curve its ECDSA
	// key must be on, "" for any key the name can be used with.
	var curves map[Name]Name
	switch use {
	case UseCertificateIssuerSignature:
		if key != nil {
			return name == issuerSignature(key)
		}
		curves = map[Name]Name{
			Name(types.SigSHA256WithRSA): "", Name(types.SigECDSAWithSHA256): "",
			Name(types.SigECDSAWithSHA384): "", Name(types.SigECDSAWithSHA512): "",
			Name(types.SigEd25519): "",
		}
	case UseServiceAccountToken:
		curves = map[Name]Name{
			Name(types.SigSHA256WithRSA):   "",
			Name(types.SigECDSAWithSHA256): Name(types.CurveP256),
			Name(types.SigECDSAWithSHA384): Name(types.CurveP384),
			Name(types.SigECDSAWithSHA512): Name(types.CurveP521),
		}
	case UseTransparencyLogSignature:
		curves = map[Name]Name{
			Name(types.SigEd25519):         "",
			Name(types.SigECDSAWithSHA256): Name(types.CurveP256),
		}
	default:
		return true
	}
	curve, ok := curves[name]
	if !ok {
		return false
	}
	return key == nil || key.Algorithm != Name(types.AlgorithmECDSA) || curve == "" || curve == key.Curve
}

// validatedCall parses the use, validates both policies and rates the key
// (nil for none), as Allowed and Choose do before anything else.
func validatedCall(use Use, operator, tenant *Policy, key *Key) (op, tn *UsePolicy, keyBits int, err error) {
	if _, err := ParseUse(string(use)); err != nil {
		return nil, nil, 0, err
	}
	if err := operator.Validate(); err != nil {
		return nil, nil, 0, fmt.Errorf("operator policy: %w", err)
	}
	if err := tenant.Validate(); err != nil {
		return nil, nil, 0, fmt.Errorf("tenant policy: %w", err)
	}
	if key != nil {
		if keyBits, err = key.strengthFor(use); err != nil {
			return nil, nil, 0, err
		}
	}
	return operator.forUse(use), tenant.forUse(use), keyBits, nil
}

// rsaKeyedStrength rates a name of the kind under an RSA key of keyBits
// strength. A name that uses the RSA key is rated by the key and not at
// the smallest modulus (an RSA signature by the weaker of the key and its
// digest's collision resistance); a name that does not is bounded by it.
// A hybrid signature pair with an RSA classical half rates each half on
// its own, the RSA half as above and the post-quantum half at its
// Strength, and keeps the stronger, as Strength rates a hybrid.
func rsaKeyedStrength(kind Kind, name Name, keyBits int) (int, error) {
	if usesRSA(kind, name) && strings.Contains(string(name), hybridSeparator) {
		if _, err := Strength(kind, name); err != nil {
			return 0, err
		}
		h, err := ParseHybrid(string(name))
		if err != nil {
			return 0, err
		}
		classical, err := rsaKeyedStrength(kind, h.Classical, keyBits)
		if err != nil {
			return 0, err
		}
		return max(classical, strengthTable[KindSignature][h.PostQuantum]), nil
	}
	if !usesRSA(kind, name) {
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

// achievableRSAStrength rates a name that uses an RSA key for a call that
// names no key (the policy set: policystore.Within, discovery): the
// strength it reaches under the largest modulus go-xkms generates or
// imports (types.RSAKeySize4096, which ValidateRSAKeySize holds every RSA
// key to: 128 bits by SP 800-57 Table 2), as rsaKeyedStrength rates it
// under a key. The policy set holds every RSA name some supported key
// size can bring to a minimum, and no name only a larger modulus could,
// and the call's key narrows it (contract §4): a keyed Allowed under a
// supported key never admits an RSA name the keyless one leaves out.
func achievableRSAStrength(kind Kind, name Name) (int, error) {
	largest := Key{Algorithm: Name(types.AlgorithmRSA), Bits: types.RSAKeySize4096}
	bits, err := largest.Strength()
	if err != nil {
		return 0, err
	}
	return rsaKeyedStrength(kind, name, bits)
}

// achievableKeyStrength rates a key algorithm name for a call that names
// no key: an ECDSA name at P-521 and an AES name at a 256-bit key, the
// strongest parameters it covers, as effectiveStrength rates it by a key
// of them; any other at its Strength. A keyed Allowed then never admits a
// key algorithm name the keyless one leaves out (contract §4).
func achievableKeyStrength(name Name) (int, error) {
	switch name {
	case Name(types.AlgorithmECDSA):
		return (&Key{Algorithm: name, Curve: Name(types.CurveP521)}).Strength()
	case Name(types.AlgorithmAES):
		return (&Key{Algorithm: name, Bits: types.AESKeySize256}).Strength()
	}
	return Strength(KindKeyAlgorithm, name)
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
// Names is not allowed, nor a signature, key wrap or suite name used
// with another key algorithm than the key's, for every use; the
// policies' minimums apply to the key's own
// parameters (Key.Strength, its RSA modulus), not only to the name. A key
// that cannot be rated is an error wrapping ErrInvalidKey or
// ErrUnknownAlgorithm. A nil policy limits nothing. Both policies are
// validated first: an invalid one (a use listed twice, an unknown class)
// is an error wrapping ErrInvalidPolicy or the name's parse error, never
// a set computed from part of it.
func Allowed(use Use, supported Set, operator, tenant *Policy, key *Key) (Set, error) {
	op, tn, keyBits, err := validatedCall(use, operator, tenant, key)
	if err != nil {
		return nil, err
	}
	out := make(Set)
	for name := range supported {
		if _, ok := admits(use, name, op, tn, key, keyBits); ok {
			out[name] = struct{}{}
		}
	}
	return out, nil
}

// Choose returns the name a use takes when no offer states a preference
// (contract §4), from the class that applies: the class the tenant policy
// sets, for the use or as its default class, else the operator's, else
// hybrid. Within that class it is the default a policy sets for the use
// (UsePolicy.Default, the tenant's before the operator's), else the first
// default of the use, else the strongest allowed name, ties broken by the
// lower name. Where policies set a default and none they set is allowed,
// the strongest allowed name takes its place, not the use's own default.
// A use with no allowed name of that class (the build
// implements it in one class, the key is classical, or its names have no
// class) keeps the names it has, taken in the same order; the class is a
// preference, and only a required class refuses.
//
// allowed is the set Allowed computed under the same policies and key (nil
// for a call that names no key); a name of it that Allowed would not admit
// under them is not chosen, and names are ranked by the strength Allowed
// rates them at under the key (an RSA key's modulus and the name's digest,
// an AES key's size), not by the name alone. With nothing allowed it
// returns ErrNoAllowedAlgorithm, never a weaker choice outside the set.
//
// A use whose default is the format's own value (DefaultFromFormat) returns
// ErrFormatDefault only when that value is in the set of the call
// (formatPermitted): a LUKS2 header value must be in allowed and
// admitted as any name is, so a retired or unsupported one is never the
// default. The caller then takes Use.FormatDefault. When it is left out
// (not supported, retired, outside an Allowed list, a minimum or a class
// it misses), the use takes the strongest allowed name as any other does.
// A default a policy sets comes before the format's own.
// A use whose default is the key's algorithm (DefaultFromKey) takes the
// strongest name allowed under that key, and with no key it has no
// default (ErrNoAllowedAlgorithm), as discovery reports none without a
// signer: a name chosen with no key may be one the key cannot produce. An
// invalid policy or an unrated key is an error, as in Allowed.
func Choose(use Use, allowed Set, operator, tenant *Policy, key *Key) (Name, error) {
	op, tn, keyBits, err := validatedCall(use, operator, tenant, key)
	if err != nil {
		return "", err
	}
	if key == nil && use.DefaultSource() == DefaultFromKey {
		return "", fmt.Errorf("%w: use %s: no key to derive the default from", ErrNoAllowedAlgorithm, use)
	}
	// admitted is the set of the call, and inClass its names of the class
	// that applies.
	admitted, inClass := make(map[Name]Kind), make(map[Name]Kind)
	applies := defaultClass(use, operator, tenant)
	for name := range allowed {
		kind, ok := admits(use, name, op, tn, key, keyBits)
		if !ok {
			continue
		}
		admitted[name] = kind
		if class, err := ClassOf(kind, name); err == nil && class == applies {
			inClass[name] = kind
		}
	}
	defaults := use.Defaults()
	if formatPermitted(use, allowed, op, tn, key, keyBits) {
		defaults = append(defaults, Name(use.FormatDefault()))
	}
	var set []Name
	for _, up := range []*UsePolicy{tn, op} {
		if up != nil && up.Default != "" {
			set = append(set, up.Default)
		}
	}
	if len(set) > 0 && !slices.ContainsFunc(set, func(d Name) bool { _, ok := admitted[d]; return ok }) {
		defaults = nil
	}
	defaults = slices.Concat(set, defaults)
	for _, names := range []map[Name]Kind{inClass, admitted} {
		name, ok := preferred(names, defaults, key, keyBits)
		if !ok {
			continue
		}
		if use.DefaultSource() == DefaultFromFormat && name == Name(use.FormatDefault()) {
			return "", fmt.Errorf("%w: use %s: %q", ErrFormatDefault, use, use.FormatDefault())
		}
		return name, nil
	}
	return "", fmt.Errorf("%w: use %s", ErrNoAllowedAlgorithm, use)
}

// preferred returns the first of the defaults that is in names, else the
// strongest of names under the key, ties broken by the lower name. ok is
// false when names holds none that can be rated.
func preferred(names map[Name]Kind, defaults []Name, key *Key, keyBits int) (best Name, ok bool) {
	for _, d := range defaults {
		if _, in := names[d]; in {
			return d, true
		}
	}
	bestBits := -1
	for name, kind := range names {
		bits, err := effectiveStrength(kind, name, key, keyBits)
		if err != nil {
			continue
		}
		if bits > bestBits || (bits == bestBits && name < best) {
			best, bestBits = name, bits
		}
	}
	return best, bestBits >= 0
}
