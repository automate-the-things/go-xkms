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

// Package agilitytest is the conformance suite of the cryptographic agility
// contract (docs/crypto-agility/engineering.md §7): it runs one
// implementation of a use against the policy rules of §4 and §6. The caller
// says how to make something under a policy and how to verify it; Run does
// the rest.
//
// Two limits of a policy are not covered. The minimum RSA modulus is judged
// on the key, which the suite does not see: the implementation tests it with
// keys on both sides of the minimum. The minimum hash output limits only a
// name that names a hash: the tests of pkg/cryptoagility cover which names
// it refuses, and the implementation tests that its calls ask.
package agilitytest

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// grace is how far from the clock the suite puts a retirement's last
// verification date, on either side of it.
const grace = time.Hour

// Policies are the policies in force for one call.
type Policies struct {
	// Operator and Tenant are the two policies; nil limits nothing.
	Operator, Tenant *cryptoagility.Policy
	// Unreadable, when set, is the error that reading the policies fails
	// with; Operator and Tenant are then nil. The call must fail with an
	// error that wraps it.
	Unreadable error
}

// Choice is how an implementation picks a name when a call states none.
type Choice struct {
	// Default is the name picked under no policy; empty is the first
	// default of the use.
	Default cryptoagility.Name
	// Names are the names it picks from; empty is Config.Names.
	Names []cryptoagility.Name
	// Strengths gives the strength in bits of a name under the key Choose
	// uses, where that is not the rating of the name: with a P-256 key,
	// ECDSA-SHA512 has 128. Nil is Config.Strengths; an empty map, for a
	// Choose with no key, ranks every name by its rating.
	Strengths map[cryptoagility.Name]int
	// Choose makes something under the policies with no name stated, and
	// returns the name it was made with.
	Choose func(t testing.TB, p Policies) (cryptoagility.Name, error)
}

// Config describes the implementation under test. Run calls Make, Verify and
// Choose one at a time, each with the policies in force for that call.
type Config struct {
	// Use is the use it implements.
	Use cryptoagility.Use
	// Names are the names it supports for the use.
	Names []cryptoagility.Name
	// Other is a name of the use that Names does not have. Where Names has
	// one name, the policy that leaves it out allows Other; empty is a name
	// of the identifier tables. Those list no key-encapsulation suite, so an
	// implementation of one suite sets it.
	Other cryptoagility.Name
	// Strengths gives, for a name that runs with keys of several sizes
	// (ECDSA, RSA, an AES key wrap), its strength in bits under the key Make
	// uses. ECDSA-SHA512 with a P-384 key has 192. A minimum strength that
	// the name misses under a weaker key is tried on it only when it is
	// listed here; the log says which names were not tried.
	Strengths map[cryptoagility.Name]int
	// Absent gives, per class no name of Names has, the reason. A use whose
	// names have no class (an AEAD) needs none.
	Absent map[cryptoagility.Class]string
	// Make does a new operation with the name under the policies and
	// returns what Verify needs to check it. Its key is at least as strong
	// as the weakest of Names is: by Strengths, else as it is rated
	// (cryptoagility.Strength).
	Make func(t testing.TB, p Policies, name cryptoagility.Name) (product any, err error)
	// Verify verifies, decrypts or unwraps a product of Make, made under
	// other policies, under these policies. It must check the product
	// itself, not only the policy: that the signature is valid, or that what
	// it recovers is what Make protected.
	Verify func(t testing.TB, p Policies, name cryptoagility.Name, product any) error
	// Choice is how it picks a name; nil when every call states one, and
	// NoChoice then says why.
	Choice   *Choice
	NoChoice string
	// Now is the clock the implementation judges a last verification date
	// by; nil is time.Now.
	Now func() time.Time
}

// rule is one rule of the contract; check returns what breaks it.
type rule struct {
	name  string
	check func(t testing.TB, c Config) error
}

var rules = []rule{
	{"every class is supported or reported absent", checkClasses},
	{"no policy allows every supported name", checkNoPolicy},
	{"an allowed name works", checkAllowed},
	{"a name outside the policy is refused", checkOutside},
	{"a retired name verifies until its last date", checkInGrace},
	{"a retired name is refused after its last date", checkPastGrace},
	{"a minimum strength refuses a weaker name", checkMinStrength},
	{"a required class refuses every other class", checkRequiredClass},
	{"a tenant policy only narrows", checkTenantNarrows},
	{"the default gives way to the strongest allowed name", checkChoice},
	{"nothing allowed is an error", checkNothingAllowed},
	{"a policy that cannot be read refuses", checkUnreadable},
}

// Run runs every rule of the suite against the implementation, one subtest
// per rule.
func Run(t *testing.T, c Config) {
	t.Helper()
	if err := c.validate(); err != nil {
		t.Fatalf("agilitytest: %v", err)
	}
	for class, reason := range c.Absent {
		t.Logf("use %s: class %s is absent: %s", c.Use, class, reason)
	}
	if c.Choice == nil {
		t.Logf("use %s: no choice of a name: %s", c.Use, c.NoChoice)
	}
	for _, r := range rules {
		t.Run(r.name, func(t *testing.T) {
			if err := r.check(t, c); err != nil {
				t.Error(err)
			}
		})
	}
}

// validate checks that the configuration can be run at all.
func (c Config) validate() error {
	if _, err := cryptoagility.ParseUse(string(c.Use)); err != nil {
		return err
	}
	if len(c.Names) == 0 {
		return fmt.Errorf("use %s: Names is empty", c.Use)
	}
	if c.Other != "" {
		if _, err := c.Use.KindOf(c.Other); err != nil {
			return fmt.Errorf("use %s: Other: %w", c.Use, err)
		}
		if slices.Contains(c.Names, c.Other) {
			return fmt.Errorf("use %s: Other %q is one of Names", c.Use, c.Other)
		}
	}
	if err := c.validateStrengths("Strengths", c.Strengths, c.Names); err != nil {
		return err
	}
	for _, n := range c.Names {
		if _, err := c.Use.KindOf(n); err != nil {
			return err
		}
		if _, err := c.other(n); err != nil {
			return err
		}
	}
	if c.Make == nil || c.Verify == nil {
		return fmt.Errorf("use %s: Make and Verify are required", c.Use)
	}
	if c.Choice == nil && c.NoChoice == "" {
		return fmt.Errorf("use %s: no Choice, and NoChoice gives no reason", c.Use)
	}
	if c.Choice != nil && c.Choice.Choose == nil {
		return fmt.Errorf("use %s: Choice.Choose is required", c.Use)
	}
	if c.Choice != nil {
		return c.validateStrengths("Choice.Strengths", c.Choice.Strengths, c.choiceNames())
	}
	return nil
}

// validateStrengths checks that the field gives strengths to names only, and
// none that no key gives the name.
func (c Config) validateStrengths(field string, strengths map[cryptoagility.Name]int, names []cryptoagility.Name) error {
	for _, n := range slices.Sorted(maps.Keys(strengths)) {
		if !slices.Contains(names, n) {
			return fmt.Errorf("use %s: %s has %q, which is not one of the names", c.Use, field, n)
		}
		if bits := strengths[n]; bits < 1 || c.missesUnderEveryKey(n, bits) {
			return fmt.Errorf("use %s: %s gives %s %d bits, which no key gives it", c.Use, field, n, bits)
		}
	}
	return nil
}

// now reads the implementation's clock.
func (c Config) now() time.Time {
	if c.Now == nil {
		return time.Now()
	}
	return c.Now()
}

// other returns a name of the use that is not name: a supported one, or
// else Config.Other, or else one of the identifier tables.
func (c Config) other(name cryptoagility.Name) (cryptoagility.Name, error) {
	for _, n := range c.Names {
		if n != name {
			return n, nil
		}
	}
	if c.Other != "" {
		return c.Other, nil
	}
	for _, id := range append(cryptoagility.Identifiers(), cryptoagility.FormatIdentifiers()...) {
		if _, err := c.Use.KindOf(id.Name); err == nil && id.Name != name {
			return id.Name, nil
		}
	}
	return "", fmt.Errorf("use %s: no second name beside %q to write a policy with: set Other", c.Use, name)
}

// allow is a policy that allows only the names for the use.
func (c Config) allow(names ...cryptoagility.Name) *cryptoagility.Policy {
	return c.limit(cryptoagility.UsePolicy{Allowed: names})
}

// limit is a policy that limits only the use.
func (c Config) limit(up cryptoagility.UsePolicy) *cryptoagility.Policy {
	up.Use = c.Use
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
}

// retire is a policy that retires the name for the use; a zero until gives
// it no last verification date.
func (c Config) retire(name cryptoagility.Name, until time.Time) *cryptoagility.Policy {
	return c.limit(cryptoagility.UsePolicy{Retired: []cryptoagility.Retirement{{Name: name, VerifyUntil: until}}})
}

// each runs check for every supported name and joins what fails.
func (c Config) each(check func(name cryptoagility.Name) error) error {
	var errs []error
	for _, n := range c.Names {
		if err := check(n); err != nil {
			errs = append(errs, fmt.Errorf("use %s, name %s: %w", c.Use, n, err))
		}
	}
	return errors.Join(errs...)
}

// works checks that the name makes and verifies under the policies.
func (c Config) works(t testing.TB, p Policies, name cryptoagility.Name) error {
	product, err := c.Make(t, p, name)
	if err != nil {
		return fmt.Errorf("new use: %w", err)
	}
	if err := c.Verify(t, p, name, product); err != nil {
		return fmt.Errorf("verification: %w", err)
	}
	return nil
}

// refusesNew checks that new use of the name is refused with
// ErrNoAllowedAlgorithm.
func (c Config) refusesNew(t testing.TB, p Policies, name cryptoagility.Name) error {
	_, err := c.Make(t, p, name)
	return want("new use", err, cryptoagility.ErrNoAllowedAlgorithm)
}

// refusesVerify makes a product under no policy and checks that its
// verification under the policies is refused with target.
func (c Config) refusesVerify(t testing.TB, p Policies, name cryptoagility.Name, target error) error {
	product, err := c.Make(t, Policies{}, name)
	if err != nil {
		return fmt.Errorf("new use under no policy: %w", err)
	}
	return want("verification", c.Verify(t, p, name, product), target)
}

// refuses checks that the policies leave the name out of new use and of
// verification.
func (c Config) refuses(t testing.TB, p Policies, name cryptoagility.Name) error {
	return errors.Join(c.refusesNew(t, p, name),
		c.refusesVerify(t, p, name, cryptoagility.ErrNoAllowedAlgorithm))
}

// verifies makes a product under no policy and checks that it verifies under
// the policies, which retire its name at a date still to come.
func (c Config) verifies(t testing.TB, p Policies, name cryptoagility.Name) error {
	product, err := c.Make(t, Policies{}, name)
	if err != nil {
		return fmt.Errorf("new use under no policy: %w", err)
	}
	if err := c.Verify(t, p, name, product); err != nil {
		return fmt.Errorf("verification before the last date: %w", err)
	}
	return nil
}

// want returns an error unless err wraps target.
func want(what string, err, target error) error {
	if errors.Is(err, target) {
		return nil
	}
	return fmt.Errorf("%s returned error %v, want %w", what, err, target)
}

// classes are the classes a policy can require.
var classes = []cryptoagility.Class{
	cryptoagility.ClassClassical, cryptoagility.ClassPostQuantum, cryptoagility.ClassHybrid,
}

// classOf is the class of a name of the use.
func (c Config) classOf(name cryptoagility.Name) (cryptoagility.Class, error) {
	kind, err := c.Use.KindOf(name)
	if err != nil {
		return cryptoagility.ClassNone, err
	}
	return cryptoagility.ClassOf(kind, name)
}

// strength is the strength of a name of the use, in bits: the one given for
// its key, else the rating of the name.
func (c Config) strength(name cryptoagility.Name) (int, error) {
	if bits, ok := c.Strengths[name]; ok {
		return bits, nil
	}
	kind, err := c.Use.KindOf(name)
	if err != nil {
		return 0, err
	}
	return cryptoagility.Strength(kind, name)
}

func checkClasses(_ testing.TB, c Config) error {
	have := map[cryptoagility.Class]bool{}
	for _, n := range c.Names {
		class, err := c.classOf(n)
		if err != nil {
			return err
		}
		have[class] = true
	}
	if len(have) == 1 && have[cryptoagility.ClassNone] {
		return nil
	}
	var errs []error
	for _, class := range classes {
		switch reason := c.Absent[class]; {
		case have[class] && reason != "":
			errs = append(errs, fmt.Errorf("use %s: class %s is in Absent, but Names has a name of it", c.Use, class))
		case !have[class] && reason == "":
			errs = append(errs, fmt.Errorf("use %s: Names has no %s name, and Absent gives no reason", c.Use, class))
		}
	}
	return errors.Join(errs...)
}

func checkNoPolicy(t testing.TB, c Config) error {
	return c.each(func(name cryptoagility.Name) error { return c.works(t, Policies{}, name) })
}

func checkAllowed(t testing.TB, c Config) error {
	return c.each(func(name cryptoagility.Name) error {
		return c.works(t, Policies{Operator: c.allow(name)}, name)
	})
}

func checkOutside(t testing.TB, c Config) error {
	return c.each(func(name cryptoagility.Name) error {
		other, err := c.other(name)
		if err != nil {
			return err
		}
		return c.refuses(t, Policies{Operator: c.allow(other)}, name)
	})
}

func checkInGrace(t testing.TB, c Config) error {
	return c.each(func(name cryptoagility.Name) error {
		p := Policies{Operator: c.retire(name, c.now().Add(grace))}
		return errors.Join(c.refusesNew(t, p, name), c.verifies(t, p, name))
	})
}

func checkPastGrace(t testing.TB, c Config) error {
	return c.each(func(name cryptoagility.Name) error {
		var errs []error
		// With no date, verification stops with use.
		for _, until := range []time.Time{c.now().Add(-grace), {}} {
			p := Policies{Operator: c.retire(name, until)}
			errs = append(errs, c.refusesNew(t, p, name),
				c.refusesVerify(t, p, name, cryptoagility.ErrAlgorithmRetired))
		}
		return errors.Join(errs...)
	})
}

// eitherPolicy is the limit as the operator's policy, then as the tenant's.
func eitherPolicy(limit *cryptoagility.Policy) []Policies {
	return []Policies{{Operator: limit}, {Tenant: limit}}
}

// missesUnderEveryKey reports whether the name misses a minimum strength
// whatever its key. A name that runs with keys of several sizes is rated by
// its key, and a check that has no key leaves it in where some key meets the
// minimum.
func (c Config) missesUnderEveryKey(name cryptoagility.Name, bits int) bool {
	limit := c.limit(cryptoagility.UsePolicy{MinStrength: bits})
	return errors.Is(cryptoagility.Permit(c.Use, name, limit, nil), cryptoagility.ErrNoAllowedAlgorithm)
}

// weakKeys are the weakest key of each algorithm that has several sizes. An
// AES-256 key is one of them: AES-XTS splits it into two AES-128 halves.
var weakKeys = []*cryptoagility.Key{
	{Algorithm: cryptoagility.Name(types.AlgorithmRSA), Bits: 2048},
	{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP224)},
	{Algorithm: cryptoagility.Name(types.AlgorithmAES), Bits: 128},
	{Algorithm: cryptoagility.Name(types.AlgorithmAES), Bits: 256},
}

// meets reports whether the name is known to meet a minimum strength: by the
// strength given for its key, else under every key it runs with. Where
// neither meets nor missesUnderEveryKey is true, the key decides.
func (c Config) meets(name cryptoagility.Name, bits int) bool {
	if given, ok := c.Strengths[name]; ok {
		return given >= bits
	}
	// A pair is as strong as its stronger half, and no single key has both.
	if pair, err := cryptoagility.ParseHybrid(string(name)); err == nil {
		half := Config{Use: c.Use}
		return half.meets(pair.Classical, bits) || half.meets(pair.PostQuantum, bits)
	}
	if rated, err := c.strength(name); err != nil || rated < bits {
		return false
	}
	supported := cryptoagility.NewSet(name)
	limit := c.limit(cryptoagility.UsePolicy{MinStrength: bits})
	for _, key := range weakKeys {
		runs, err := cryptoagility.Allowed(c.Use, supported, nil, nil, key)
		if err != nil {
			return false
		}
		strong, err := cryptoagility.Allowed(c.Use, supported, limit, nil, key)
		if err != nil || len(strong) < len(runs) {
			return false
		}
	}
	return true
}

// minimums are two minimum strengths: lowest, which every name meets, and
// restrictive, the lowest one from the strongest name's strength up that
// some name misses under every key, or 0 when there is none.
func (c Config) minimums() (lowest, restrictive int, err error) {
	lowest, strongest := cryptoagility.MaxPolicyBits, 0
	for _, n := range c.Names {
		bits, err := c.strength(n)
		if err != nil {
			return 0, 0, err
		}
		lowest, strongest = min(lowest, bits), max(strongest, bits)
	}
	for bits := max(strongest, 1); bits <= cryptoagility.MaxPolicyBits; bits++ {
		for _, n := range c.Names {
			if c.missesUnderEveryKey(n, bits) {
				return lowest, bits, nil
			}
		}
	}
	return lowest, 0, nil
}

// keepsMinimum checks the name under policies whose minimum strength is
// bits: refused when it misses the minimum under every key, working when it
// is known to meet it, and not tried, with the reason in the log, when its
// key decides and is not known to be strong enough.
func (c Config) keepsMinimum(t testing.TB, p Policies, name cryptoagility.Name, bits int) error {
	var err error
	switch given, ok := c.Strengths[name]; {
	case c.missesUnderEveryKey(name, bits):
		err = c.refuses(t, p, name)
	case c.meets(name, bits):
		err = c.works(t, p, name)
	case ok:
		t.Logf("use %s: %s is not tried under a minimum strength of %d: it has %d under its key", c.Use, name, bits, given)
	default:
		t.Logf("use %s: %s is not tried under a minimum strength of %d: its key decides, and Strengths does not list it", c.Use, name, bits)
	}
	if err != nil {
		return fmt.Errorf("minimum strength %d: %w", bits, err)
	}
	return nil
}

// checkMinStrength sets a minimum every name meets, then one that some name
// misses: the others must still work under it.
func checkMinStrength(t testing.TB, c Config) error {
	lowest, restrictive, err := c.minimums()
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range eitherPolicy(c.limit(cryptoagility.UsePolicy{MinStrength: lowest})) {
		errs = append(errs, c.each(func(name cryptoagility.Name) error { return c.works(t, p, name) }))
	}
	if restrictive == 0 {
		t.Logf("use %s: no minimum strength refuses any of the names, so none was refused", c.Use)
		return errors.Join(errs...)
	}
	for _, p := range eitherPolicy(c.limit(cryptoagility.UsePolicy{MinStrength: restrictive})) {
		errs = append(errs, c.each(func(name cryptoagility.Name) error { return c.keepsMinimum(t, p, name, restrictive) }))
	}
	if !slices.ContainsFunc(c.Names, func(name cryptoagility.Name) bool { return c.meets(name, restrictive) }) {
		t.Logf("use %s: no name is known to meet a minimum strength of %d, so none was tried that should work under it", c.Use, restrictive)
	}
	return errors.Join(errs...)
}

// checkRequiredClass requires each class in turn. A name that has no class
// is refused by all of them.
func checkRequiredClass(t testing.TB, c Config) error {
	return c.each(func(name cryptoagility.Name) error {
		class, err := c.classOf(name)
		if err != nil {
			return err
		}
		var errs []error
		for _, required := range classes {
			for _, p := range eitherPolicy(c.limit(cryptoagility.UsePolicy{RequiredClass: required})) {
				if required == class {
					errs = append(errs, c.works(t, p, name))
				} else {
					errs = append(errs, c.refuses(t, p, name))
				}
			}
		}
		return errors.Join(errs...)
	})
}

// bothLimit are the policies that each set a limit of their own on the use.
func (c Config) bothLimit(operator, tenant cryptoagility.UsePolicy) Policies {
	return Policies{Operator: c.limit(operator), Tenant: c.limit(tenant)}
}

// checkBothMinimums sets a minimum strength in both policies: the stricter
// one applies, whichever policy has it.
func checkBothMinimums(t testing.TB, c Config) error {
	lowest, restrictive, err := c.minimums()
	if err != nil {
		return err
	}
	// A minimum of zero sets none.
	lowest = max(lowest, 1)
	if restrictive <= lowest {
		t.Logf("use %s: no minimum strength beside %d refuses a name, so no two minimums were tried together", c.Use, lowest)
		return nil
	}
	low, high := cryptoagility.UsePolicy{MinStrength: lowest}, cryptoagility.UsePolicy{MinStrength: restrictive}
	return c.each(func(name cryptoagility.Name) error {
		return errors.Join(
			labelled("the operator's minimum strength is the higher", c.keepsMinimum(t, c.bothLimit(high, low), name, restrictive)),
			labelled("the tenant's minimum strength is the higher", c.keepsMinimum(t, c.bothLimit(low, high), name, restrictive)),
		)
	})
}

// checkBothClasses requires a different class in each policy, which leaves
// nothing.
func checkBothClasses(t testing.TB, c Config) error {
	return c.each(func(name cryptoagility.Name) error {
		var errs []error
		for _, operator := range classes {
			for _, tenant := range classes {
				if operator == tenant {
					continue
				}
				p := c.bothLimit(cryptoagility.UsePolicy{RequiredClass: operator}, cryptoagility.UsePolicy{RequiredClass: tenant})
				errs = append(errs, labelled(
					fmt.Sprintf("the operator requires class %s, the tenant %s", operator, tenant), c.refuses(t, p, name)))
			}
		}
		return errors.Join(errs...)
	})
}

// labelled says in which case err, when there is one, came up.
func labelled(what string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", what, err)
}

func checkTenantNarrows(t testing.TB, c Config) error {
	return errors.Join(checkNarrowedNames(t, c), checkBothMinimums(t, c), checkBothClasses(t, c))
}

// checkNarrowedNames sets the allow-lists and the retirements of the two
// policies against each other.
func checkNarrowedNames(t testing.TB, c Config) error {
	return c.each(func(name cryptoagility.Name) error {
		other, err := c.other(name)
		if err != nil {
			return err
		}
		both := c.allow(name, other)
		narrowed := Policies{Operator: both, Tenant: c.allow(other)}
		widened := Policies{Operator: c.allow(other), Tenant: c.allow(name)}
		// The tenant's later date does not extend the operator's.
		extended := Policies{
			Operator: c.retire(name, c.now().Add(-grace)),
			Tenant:   c.retire(name, c.now().Add(grace)),
		}
		inGrace := Policies{Tenant: c.retire(name, c.now().Add(grace))}
		pastGrace := Policies{Tenant: c.retire(name, c.now().Add(-grace))}
		var errs []error
		add := func(what string, err error) { errs = append(errs, labelled(what, err)) }
		add("the tenant allows the name too", c.works(t, Policies{Operator: both, Tenant: c.allow(name)}, name))
		add("the tenant leaves the name out", c.refuses(t, narrowed, name))
		add("the tenant adds a name", c.refuses(t, widened, name))
		add("the tenant extends a last date", c.refusesVerify(t, extended, name, cryptoagility.ErrAlgorithmRetired))
		add("the tenant alone retires the name", c.refusesNew(t, inGrace, name))
		add("the tenant alone retires the name", c.verifies(t, inGrace, name))
		add("the last date of the tenant alone is past", c.refusesNew(t, pastGrace, name))
		add("the last date of the tenant alone is past", c.refusesVerify(t, pastGrace, name, cryptoagility.ErrAlgorithmRetired))
		return errors.Join(errs...)
	})
}

// choiceNames are the names the choice picks from.
func (c Config) choiceNames() []cryptoagility.Name {
	if len(c.Choice.Names) == 0 {
		return c.Names
	}
	return c.Choice.Names
}

// checkChoice takes the default out of the policy, then each next choice,
// so every name the implementation picks from is the expected one once.
func checkChoice(t testing.TB, c Config) error {
	if c.Choice == nil {
		return nil
	}
	// The choice ranks the names under its own key.
	if c.Choice.Strengths != nil {
		c.Strengths = c.Choice.Strengths
	}
	left := cryptoagility.NewSet(c.choiceNames()...)
	next, err := c.pick(left)
	if err != nil {
		return err
	}
	if d := c.Choice.Default; d != "" && d != next {
		t.Logf("use %s: the default expected is %s: Choice.Default overrides the default of the use, %s", c.Use, d, next)
		next = d
	}
	var p Policies
	for {
		got, err := c.Choice.Choose(t, p)
		if err != nil {
			return fmt.Errorf("use %s: choosing among %d names: %w", c.Use, len(left), err)
		}
		if got != next {
			return fmt.Errorf("use %s: chose %q among %d names, want %q", c.Use, got, len(left), next)
		}
		delete(left, next)
		if len(left) == 0 {
			return nil
		}
		p = Policies{Operator: c.allow(slices.Sorted(maps.Keys(left))...)}
		if next, err = c.pick(left); err != nil {
			return err
		}
	}
}

// pick is the contract's choice among the names: the first default of the
// use that is one of them, else the strongest under the key (Strengths), ties
// broken by the lower name. It does not call cryptoagility.Choose, which an implementation may
// be built on.
func (c Config) pick(names cryptoagility.Set) (cryptoagility.Name, error) {
	for _, d := range append(c.Use.Defaults(), cryptoagility.Name(c.Use.FormatDefault())) {
		if names.Contains(d) {
			return d, nil
		}
	}
	var best cryptoagility.Name
	bestBits := -1
	for _, n := range slices.Sorted(maps.Keys(names)) {
		bits, err := c.strength(n)
		if err != nil {
			return "", err
		}
		if bits > bestBits {
			best, bestBits = n, bits
		}
	}
	return best, nil
}

func checkNothingAllowed(t testing.TB, c Config) error {
	name := c.Names[0]
	other, err := c.other(name)
	if err != nil {
		return err
	}
	// The two policies have no name in common.
	p := Policies{Operator: c.allow(name), Tenant: c.allow(other)}
	err = c.each(func(name cryptoagility.Name) error { return c.refusesNew(t, p, name) })
	if c.Choice == nil {
		return err
	}
	_, chosen := c.Choice.Choose(t, p)
	return errors.Join(err, want("a call that states no name", chosen, cryptoagility.ErrNoAllowedAlgorithm))
}

// checkUnreadable holds every call to the read error itself: any other
// error may come from a call that never noticed the policies are missing.
func checkUnreadable(t testing.TB, c Config) error {
	p := Policies{Unreadable: errors.New("agilitytest: the policy cannot be read")}
	err := c.each(func(name cryptoagility.Name) error {
		product, err := c.Make(t, Policies{}, name)
		if err != nil {
			return fmt.Errorf("new use under no policy: %w", err)
		}
		_, made := c.Make(t, p, name)
		return errors.Join(want("new use", made, p.Unreadable),
			want("verification", c.Verify(t, p, name, product), p.Unreadable))
	})
	if c.Choice == nil {
		return err
	}
	_, chosen := c.Choice.Choose(t, p)
	return errors.Join(err, want("a call that states no name", chosen, p.Unreadable))
}
