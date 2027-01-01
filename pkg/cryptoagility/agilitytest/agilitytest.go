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
	// Absent gives, per class no name of Names has, the reason. A use whose
	// names have no class (an AEAD) needs none.
	Absent map[cryptoagility.Class]string
	// Make does a new operation with the name under the policies and
	// returns what Verify needs to check it. Its key is at least as strong
	// as the weakest of Names is rated (cryptoagility.Strength).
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

// strength is the rating of a name of the use, in bits.
func (c Config) strength(name cryptoagility.Name) (int, error) {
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

// checkMinStrength sets a minimum every name meets, then the lowest one
// from the strongest name's rating up that some name misses. A name that
// runs with keys of several sizes (RSA, an AES key wrap) is rated by its
// key, which the suite does not see, so cryptoagility.Permit says which
// names miss the minimum under every key.
func checkMinStrength(t testing.TB, c Config) error {
	weakest, strongest := cryptoagility.MaxPolicyBits, 0
	for _, n := range c.Names {
		bits, err := c.strength(n)
		if err != nil {
			return err
		}
		weakest, strongest = min(weakest, bits), max(strongest, bits)
	}
	var errs []error
	for _, p := range eitherPolicy(c.limit(cryptoagility.UsePolicy{MinStrength: weakest})) {
		errs = append(errs, c.each(func(name cryptoagility.Name) error { return c.works(t, p, name) }))
	}
	for bits := strongest; bits <= cryptoagility.MaxPolicyBits; bits++ {
		limit := c.limit(cryptoagility.UsePolicy{MinStrength: bits})
		missed := cryptoagility.NewSet()
		for _, n := range c.Names {
			if errors.Is(cryptoagility.Permit(c.Use, n, limit, nil), cryptoagility.ErrNoAllowedAlgorithm) {
				missed[n] = struct{}{}
			}
		}
		if len(missed) == 0 {
			continue
		}
		for _, p := range eitherPolicy(limit) {
			errs = append(errs, c.each(func(name cryptoagility.Name) error {
				if !missed.Contains(name) {
					return nil
				}
				return c.refuses(t, p, name)
			}))
		}
		return errors.Join(errs...)
	}
	t.Logf("use %s: no minimum strength refuses any of the names, so none was refused", c.Use)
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

func checkTenantNarrows(t testing.TB, c Config) error {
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
		add := func(what string, err error) {
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", what, err))
			}
		}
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

// checkChoice takes the default out of the policy, then each next choice,
// so every name the implementation picks from is the expected one once.
func checkChoice(t testing.TB, c Config) error {
	if c.Choice == nil {
		return nil
	}
	names := c.Choice.Names
	if len(names) == 0 {
		names = c.Names
	}
	left := cryptoagility.NewSet(names...)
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
// use that is one of them, else the strongest, ties broken by the lower
// name. It does not call cryptoagility.Choose, which an implementation may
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
