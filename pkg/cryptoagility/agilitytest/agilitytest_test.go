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

package agilitytest

import (
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The reference implementation judges dates by a clock that stands still in
// the past, so a suite that read any other clock would fail it.
var referenceNow = time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)

const (
	ecdsa256 = cryptoagility.Name(types.SigECDSAWithSHA256)
	ecdsa384 = cryptoagility.Name(types.SigECDSAWithSHA384)
	ecdsa512 = cryptoagility.Name(types.SigECDSAWithSHA512)
	mldsa65  = cryptoagility.Name("ML-DSA-65")
	hybrid   = ecdsa384 + "+" + mldsa65

	aesKWP    = cryptoagility.Name(types.WrapAESKWP)
	aes256KWP = cryptoagility.Name(types.WrapAES256KWP)
	rsaOAEP   = cryptoagility.Name(types.WrapRSAOAEPSHA256)
)

// reference is a correct implementation of a use on the policy functions of
// pkg/cryptoagility; its product is the name it was made with.
func reference(use cryptoagility.Use, names ...cryptoagility.Name) Config {
	return Config{
		Use:   use,
		Names: names,
		Make: func(_ testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			if p.Unreadable != nil {
				return nil, p.Unreadable
			}
			return name, cryptoagility.Permit(use, name, p.Operator, p.Tenant)
		},
		Verify: func(_ testing.TB, p Policies, _ cryptoagility.Name, product any) error {
			if p.Unreadable != nil {
				return p.Unreadable
			}
			return cryptoagility.PermitVerify(use, product.(cryptoagility.Name), p.Operator, p.Tenant, referenceNow)
		},
		Choice: &Choice{Choose: func(_ testing.TB, p Policies) (cryptoagility.Name, error) {
			if p.Unreadable != nil {
				return "", p.Unreadable
			}
			allowed, err := cryptoagility.Allowed(use, cryptoagility.NewSet(names...), p.Operator, p.Tenant, nil)
			if err != nil {
				return "", err
			}
			return cryptoagility.Choose(use, allowed, p.Operator, p.Tenant, nil)
		}},
		Now: func() time.Time { return referenceNow },
	}
}

// signedDocument is the reference over a name of each class.
func signedDocument() Config {
	return reference(cryptoagility.UseSignedDocument, ecdsa256, ecdsa384, mldsa65, hybrid)
}

// keyReleaseWrap is the reference over the one suite pkg/keyrelease has.
func keyReleaseWrap() Config {
	c := reference(cryptoagility.UseKeyReleaseWrap, "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM")
	c.Other = "DHKEM-P-384/HKDF-SHA-384/AES-256-GCM"
	c.Absent = map[cryptoagility.Class]string{
		cryptoagility.ClassPostQuantum: "not built",
		cryptoagility.ClassHybrid:      "not built",
	}
	return c
}

func TestRun_ReferencePasses(t *testing.T) {
	t.Run("every class", func(t *testing.T) { Run(t, signedDocument()) })
	t.Run("names of no class", func(t *testing.T) {
		Run(t, reference(cryptoagility.UseStoredSecret,
			cryptoagility.Name(types.AEADAES128GCM), cryptoagility.Name(types.AEADAES256GCM)))
	})
	t.Run("one name and no choice", func(t *testing.T) {
		c := reference(cryptoagility.UseSignedDocument, mldsa65)
		c.Choice, c.NoChoice = nil, "every call states its name"
		c.Absent = map[cryptoagility.Class]string{
			cryptoagility.ClassClassical: "not built",
			cryptoagility.ClassHybrid:    "not built",
		}
		Run(t, c)
	})
	t.Run("one suite, the second named by the fixture", func(t *testing.T) { Run(t, keyReleaseWrap()) })
	t.Run("one key for every name", func(t *testing.T) { Run(t, oneP256Key()) })
	t.Run("a default of its own", func(t *testing.T) {
		c := signedDocument()
		choose := c.Choice.Choose
		c.Choice.Default = ecdsa256
		c.Choice.Choose = func(t testing.TB, p Policies) (cryptoagility.Name, error) {
			if p.Unreadable == nil && cryptoagility.Permit(c.Use, ecdsa256, p.Operator, p.Tenant) == nil {
				return ecdsa256, nil
			}
			return choose(t, p)
		}
		Run(t, c)
	})
}

// TestCheckChoice_RanksByStrength leaves two names that are not a default of
// the use, so only their strength says which is next.
func TestCheckChoice_RanksByStrength(t *testing.T) {
	config := func(next cryptoagility.Name) (Config, *[]cryptoagility.Name) {
		c := reference(cryptoagility.UseSignedDocument, ecdsa256, ecdsa384, ecdsa512)
		var chosen []cryptoagility.Name
		choose := c.Choice.Choose
		c.Choice.Choose = func(t testing.TB, p Policies) (cryptoagility.Name, error) {
			name, err := choose(t, p)
			if len(chosen) == 1 {
				name = next
			}
			chosen = append(chosen, name)
			return name, err
		}
		return c, &chosen
	}

	c, chosen := config(ecdsa512)
	require.NoError(t, checkChoice(t, c))
	assert.Equal(t, []cryptoagility.Name{ecdsa384, ecdsa512, ecdsa256}, *chosen)

	c, _ = config(ecdsa256)
	assert.ErrorContains(t, checkChoice(t, c), `chose "ECDSA-SHA256" among 2 names, want "ECDSA-SHA512"`)
}

// keyed is the reference for an implementation that judges new use by the key
// of each name.
func keyed(use cryptoagility.Use, keys map[cryptoagility.Name]*cryptoagility.Key) Config {
	c := reference(use, slices.Sorted(maps.Keys(keys))...)
	c.Choice, c.NoChoice = nil, "every call states its name"
	wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
		if p.Unreadable != nil {
			return nil, p.Unreadable
		}
		allowed, err := cryptoagility.Allowed(use, cryptoagility.NewSet(name), p.Operator, p.Tenant, keys[name])
		if err != nil {
			return nil, err
		}
		if !allowed.Contains(name) {
			return nil, cryptoagility.ErrNoAllowedAlgorithm
		}
		return next(t, p, name)
	})(&c)
	return c
}

// keyWraps is the keyed reference over two AES key wraps, each with a
// 256-bit key, and an RSA one that misses what they meet.
func keyWraps() Config {
	aes := &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmAES), Bits: 256}
	c := keyed(cryptoagility.UseKeyServiceWrap, map[cryptoagility.Name]*cryptoagility.Key{
		aesKWP:    aes,
		aes256KWP: aes,
		rsaOAEP:   {Algorithm: cryptoagility.Name(types.AlgorithmRSA), Bits: 2048},
	})
	c.Strengths = map[cryptoagility.Name]int{aesKWP: 256, aes256KWP: 256}
	return c
}

// TestCheckMinStrength_JudgesAKeyedNameByItsKey: a name whose key is too weak
// for the minimum, or not known, is never expected to work; one whose key is
// strong enough is.
func TestCheckMinStrength_JudgesAKeyedNameByItsKey(t *testing.T) {
	p256 := &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP256)}
	signatures := keyed(cryptoagility.UseSignedDocument, map[cryptoagility.Name]*cryptoagility.Key{
		ecdsa256: p256, ecdsa512: p256,
		"ML-DSA-87": {Algorithm: "ML-DSA-87"},
	})
	require.NoError(t, checkMinStrength(t, signatures), "the strength of ECDSA-SHA512 is not given")
	signatures.Strengths = map[cryptoagility.Name]int{ecdsa512: 128}
	require.NoError(t, checkMinStrength(t, signatures), "ECDSA-SHA512 has 128 bits under its key")

	require.NoError(t, checkMinStrength(t, keyWraps()))
	rated := keyWraps()
	wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
		if name == aesKWP && p.Operator != nil && p.Operator.Uses[0].MinStrength > 128 {
			return nil, cryptoagility.ErrNoAllowedAlgorithm
		}
		return next(t, p, name)
	})(&rated)
	assert.ErrorContains(t, checkMinStrength(t, rated),
		"name AES_KWP: minimum strength 256: new use: cryptoagility: no allowed algorithm",
		"the wrap is rated by its name, not by its key")
}

func TestConfig_Meets(t *testing.T) {
	for _, tc := range []struct {
		use  cryptoagility.Use
		name cryptoagility.Name
		bits int
		want bool
	}{
		{cryptoagility.UseSignedDocument, ecdsa384, 112, true},
		{cryptoagility.UseSignedDocument, ecdsa384, 192, false},
		{cryptoagility.UseSignedDocument, mldsa65, 192, true},
		{cryptoagility.UseSignedDocument, mldsa65, 193, false},
		{cryptoagility.UseSignedDocument, hybrid, 192, true},
		{cryptoagility.UseSignedDocument, ecdsa512 + "+" + mldsa65, 256, false},
		{cryptoagility.UseKeyServiceWrap, rsaOAEP, 112, true},
		{cryptoagility.UseKeyServiceWrap, rsaOAEP, 128, false},
		{cryptoagility.UseKeyServiceWrap, aesKWP, 128, true},
		{cryptoagility.UseKeyServiceWrap, aesKWP, 256, false},
		{cryptoagility.UseStoredSecret, cryptoagility.Name(types.AEADAES256GCM), 256, true},
		{cryptoagility.UseLUKS2Cipher, "aes-xts-plain64", 128, true},
		{cryptoagility.UseLUKS2Cipher, "aes-xts-plain64", 256, false},
		{cryptoagility.UseKeyReleaseWrap, "DHKEM-P-384/HKDF-SHA-384/AES-256-GCM", 192, true},
	} {
		assert.Equal(t, tc.want, Config{Use: tc.use}.meets(tc.name, tc.bits), "%s at %d bits", tc.name, tc.bits)
	}
	given := Config{Use: cryptoagility.UseKeyServiceWrap, Strengths: map[cryptoagility.Name]int{aesKWP: 192}}
	assert.True(t, given.meets(aesKWP, 192))
	assert.False(t, given.meets(aesKWP, 193))
}

// oneP256Key is the keyed reference over the three ECDSA hash choices of one
// P-256 key, which bounds them all at 128 bits.
func oneP256Key() Config {
	const use = cryptoagility.UseSignedDocument
	key := &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP256)}
	c := keyed(use, map[cryptoagility.Name]*cryptoagility.Key{ecdsa256: key, ecdsa384: key, ecdsa512: key})
	c.Strengths = map[cryptoagility.Name]int{ecdsa256: 128, ecdsa384: 128, ecdsa512: 128}
	c.Absent = map[cryptoagility.Class]string{
		cryptoagility.ClassPostQuantum: "the key is an ECDSA key",
		cryptoagility.ClassHybrid:      "the key is an ECDSA key",
	}
	c.NoChoice = ""
	c.Choice = &Choice{Choose: func(_ testing.TB, p Policies) (cryptoagility.Name, error) {
		if p.Unreadable != nil {
			return "", p.Unreadable
		}
		allowed, err := cryptoagility.Allowed(use, cryptoagility.NewSet(c.Names...), p.Operator, p.Tenant, key)
		if err != nil {
			return "", err
		}
		return cryptoagility.Choose(use, allowed, p.Operator, p.Tenant, key)
	}}
	return c
}

// TestCheckChoice_RanksUnderTheKey: without the default, a P-256 key leaves
// two names of equal strength, and the lower name is next.
func TestCheckChoice_RanksUnderTheKey(t *testing.T) {
	c := oneP256Key()
	require.NoError(t, checkChoice(t, c))

	byName := oneP256Key()
	byName.Choice.Choose = reference(c.Use, c.Names...).Choice.Choose
	assert.ErrorContains(t, checkChoice(t, byName), `chose "ECDSA-SHA512" among 2 names, want "ECDSA-SHA256"`)

	// The key of the choice is not the one Make uses.
	own := reference(c.Use, c.Names...)
	own.Choice.Choose = c.Choice.Choose
	own.Choice.Strengths = c.Strengths
	assert.NoError(t, checkChoice(t, own))
	// A choice with no key ranks by the name alone.
	byName.Choice.Strengths = map[cryptoagility.Name]int{}
	assert.NoError(t, checkChoice(t, byName))
}

// mutants each break one rule of the reference implementation; want is a
// part of what the rule then reports.
var mutants = []struct {
	name string
	rule string
	want string
	edit func(c *Config)
}{
	{
		"a class is left out without a word", "every class is supported or reported absent",
		"Names has no hybrid name, and Absent gives no reason",
		func(c *Config) { c.Names = []cryptoagility.Name{ecdsa256, ecdsa384, mldsa65} },
	},
	{
		"a class is reported absent and supported", "every class is supported or reported absent",
		"class hybrid is in Absent, but Names has a name of it",
		func(c *Config) { c.Absent = map[cryptoagility.Class]string{cryptoagility.ClassHybrid: "not built"} },
	},
	{
		"no policy means nothing but the default", "no policy allows every supported name",
		"new use: cryptoagility: no allowed algorithm",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			if p == (Policies{}) && name != ecdsa384 {
				return nil, cryptoagility.ErrNoAllowedAlgorithm
			}
			return next(t, p, name)
		}),
	},
	{
		"any policy refuses", "an allowed name works",
		"new use: cryptoagility: no allowed algorithm",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			if p.Operator != nil {
				return nil, cryptoagility.ErrNoAllowedAlgorithm
			}
			return next(t, p, name)
		}),
	},
	{
		"new use never asks the policy", "a name outside the policy is refused",
		"new use returned error <nil>, want cryptoagility: no allowed algorithm",
		wrapMake(func(next makeFunc, t testing.TB, _ Policies, name cryptoagility.Name) (any, error) {
			return next(t, Policies{}, name)
		}),
	},
	{
		"verification never asks the policy", "a name outside the policy is refused",
		"verification returned error <nil>, want cryptoagility: no allowed algorithm",
		wrapVerify(func(next verifyFunc, t testing.TB, _ Policies, name cryptoagility.Name, product any) error {
			return next(t, Policies{}, name, product)
		}),
	},
	{
		"the refusal is another error", "a name outside the policy is refused",
		"new use returned error cryptoagility: unknown algorithm name, want cryptoagility: no allowed algorithm",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			if _, err := next(t, p, name); err != nil {
				return nil, cryptoagility.ErrUnknownAlgorithm
			}
			return name, nil
		}),
	},
	{
		"verification stops with use", "a retired name verifies until its last date",
		"verification before the last date: cryptoagility: algorithm retired",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			return next(t, withoutDates(p), name, product)
		}),
	},
	{
		"new use goes on until the last date", "a retired name verifies until its last date",
		"new use returned error <nil>, want cryptoagility: no allowed algorithm",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			if retires(p) {
				return name, nil
			}
			return next(t, p, name)
		}),
	},
	{
		"the last date is never read", "a retired name is refused after its last date",
		"verification returned error <nil>, want cryptoagility: algorithm retired",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			if retires(p) {
				return nil
			}
			return next(t, p, name, product)
		}),
	},
	{
		"new use ignores the minimum strength", "a minimum strength refuses a weaker name",
		"new use returned error <nil>, want cryptoagility: no allowed algorithm",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			return next(t, edited(p, noMinStrength), name)
		}),
	},
	{
		"verification ignores the minimum strength", "a minimum strength refuses a weaker name",
		"verification returned error <nil>, want cryptoagility: no allowed algorithm",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			return next(t, edited(p, noMinStrength), name, product)
		}),
	},
	{
		"any minimum strength refuses", "a minimum strength refuses a weaker name",
		"new use: cryptoagility: no allowed algorithm",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			return next(t, edited(p, func(up *cryptoagility.UsePolicy) {
				if up.MinStrength > 0 {
					up.MinStrength = cryptoagility.MaxPolicyBits
				}
			}), name)
		}),
	},
	{
		"a minimum strength above the weakest refuses new use of every name", "a minimum strength refuses a weaker name",
		"name ML-DSA-65: minimum strength 192: new use: cryptoagility: no allowed algorithm",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			return next(t, edited(p, overstateMinStrength), name)
		}),
	},
	{
		"a minimum strength above the weakest refuses verification of every name", "a minimum strength refuses a weaker name",
		"name ML-DSA-65: minimum strength 192: verification: cryptoagility: no allowed algorithm",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			return next(t, edited(p, overstateMinStrength), name, product)
		}),
	},
	{
		"new use ignores the required class", "a required class refuses every other class",
		"new use returned error <nil>, want cryptoagility: no allowed algorithm",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			return next(t, edited(p, noRequiredClass), name)
		}),
	},
	{
		"verification ignores the required class", "a required class refuses every other class",
		"verification returned error <nil>, want cryptoagility: no allowed algorithm",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			return next(t, edited(p, noRequiredClass), name, product)
		}),
	},
	{
		"the tenant policy replaces the operator's", "a tenant policy only narrows",
		"the tenant adds a name: new use returned error <nil>",
		func(c *Config) {
			wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
				return next(t, tenantFirst(p), name)
			})(c)
			wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
				return next(t, tenantFirst(p), name, product)
			})(c)
		},
	},
	{
		"the tenant policy is not read", "a tenant policy only narrows",
		"the tenant leaves the name out: new use returned error <nil>",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			p.Tenant = nil
			return next(t, p, name)
		}),
	},
	{
		"new use ignores the tenant's retirements", "a tenant policy only narrows",
		"the tenant alone retires the name: new use returned error <nil>",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			return next(t, withoutTenantRetirements(p), name)
		}),
	},
	{
		"verification ignores the tenant's retirements", "a tenant policy only narrows",
		"the last date of the tenant alone is past: verification returned error <nil>",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			return next(t, withoutTenantRetirements(p), name, product)
		}),
	},
	{
		"the tenant's retirement stops verification at once", "a tenant policy only narrows",
		"the tenant alone retires the name: verification before the last date: cryptoagility: algorithm retired",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			p.Tenant = withoutDates(Policies{Operator: p.Tenant}).Operator
			return next(t, p, name, product)
		}),
	},
	{
		"new use takes the tenant's minimum strength for the operator's", "a tenant policy only narrows",
		"the operator's minimum strength is the higher: minimum strength 192: new use returned error <nil>",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			return next(t, tenantMinStrength(p), name)
		}),
	},
	{
		"new use takes the operator's minimum strength for the tenant's", "a tenant policy only narrows",
		"the tenant's minimum strength is the higher: minimum strength 192: new use returned error <nil>",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			return next(t, operatorMinStrength(p), name)
		}),
	},
	{
		"new use takes the tenant's class for the operator's", "a tenant policy only narrows",
		"the operator requires class classical, the tenant post-quantum: new use returned error <nil>",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			return next(t, tenantClass(p), name)
		}),
	},
	{
		"new use takes the operator's class for the tenant's", "a tenant policy only narrows",
		"the operator requires class classical, the tenant post-quantum: new use returned error <nil>",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			return next(t, operatorClass(p), name)
		}),
	},
	{
		"verification takes the tenant's minimum strength for the operator's", "a tenant policy only narrows",
		"the operator's minimum strength is the higher: minimum strength 192: verification returned error <nil>",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			return next(t, tenantMinStrength(p), name, product)
		}),
	},
	{
		"verification takes the operator's minimum strength for the tenant's", "a tenant policy only narrows",
		"the tenant's minimum strength is the higher: minimum strength 192: verification returned error <nil>",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			return next(t, operatorMinStrength(p), name, product)
		}),
	},
	{
		"verification takes the tenant's class for the operator's", "a tenant policy only narrows",
		"the operator requires class classical, the tenant post-quantum: verification returned error <nil>",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			return next(t, tenantClass(p), name, product)
		}),
	},
	{
		"verification takes the operator's class for the tenant's", "a tenant policy only narrows",
		"the operator requires class classical, the tenant post-quantum: verification returned error <nil>",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			return next(t, operatorClass(p), name, product)
		}),
	},
	{
		"the default stays outside the policy", "the default gives way to the strongest allowed name",
		`chose "ECDSA-SHA384" among 3 names`,
		wrapChoose(func(chooseFunc, testing.TB, Policies) (cryptoagility.Name, error) { return ecdsa384, nil }),
	},
	{
		"the default gives way to a weaker name", "the default gives way to the strongest allowed name",
		`chose "ECDSA-SHA256" among 3 names`,
		wrapChoose(func(next chooseFunc, t testing.TB, p Policies) (cryptoagility.Name, error) {
			if name, err := next(t, p); err != nil || name == ecdsa384 {
				return name, err
			}
			return ecdsa256, nil
		}),
	},
	{
		"nothing allowed falls back to the default", "nothing allowed is an error",
		"a call that states no name returned error <nil>, want cryptoagility: no allowed algorithm",
		wrapChoose(func(next chooseFunc, t testing.TB, p Policies) (cryptoagility.Name, error) {
			if name, err := next(t, p); err == nil {
				return name, nil
			}
			return ecdsa384, nil
		}),
	},
	{
		"new use fails open", "a policy that cannot be read refuses",
		"new use returned error <nil>, want agilitytest: the policy cannot be read",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			p.Unreadable = nil
			return next(t, p, name)
		}),
	},
	{
		"verification fails open", "a policy that cannot be read refuses",
		"verification returned error <nil>, want agilitytest: the policy cannot be read",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			p.Unreadable = nil
			return next(t, p, name, product)
		}),
	},
	{
		"the choice fails open", "a policy that cannot be read refuses",
		"a call that states no name returned error <nil>, want agilitytest: the policy cannot be read",
		wrapChoose(func(next chooseFunc, t testing.TB, p Policies) (cryptoagility.Name, error) {
			p.Unreadable = nil
			return next(t, p)
		}),
	},
	{
		"new use takes an unreadable policy for a refusal", "a policy that cannot be read refuses",
		"new use returned error cryptoagility: no allowed algorithm, want agilitytest: the policy cannot be read",
		wrapMake(func(next makeFunc, t testing.TB, p Policies, name cryptoagility.Name) (any, error) {
			if p.Unreadable != nil {
				return nil, cryptoagility.ErrNoAllowedAlgorithm
			}
			return next(t, p, name)
		}),
	},
	{
		"verification fails for another reason", "a policy that cannot be read refuses",
		"verification returned error the product is malformed, want agilitytest: the policy cannot be read",
		wrapVerify(func(next verifyFunc, t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			if p.Unreadable != nil {
				return errors.New("the product is malformed")
			}
			return next(t, p, name, product)
		}),
	},
}

// TestRules_EachFailsAnImplementationThatBreaksIt: the rule a mutant breaks
// reports it, and no rule is without a mutant.
func TestRules_EachFailsAnImplementationThatBreaksIt(t *testing.T) {
	broken := map[string]bool{}
	for _, m := range mutants {
		broken[m.rule] = true
	}
	byName := map[string]rule{}
	for _, r := range rules {
		byName[r.name] = r
		require.NoError(t, r.check(t, signedDocument()), "the reference keeps the rule %q", r.name)
		assert.True(t, broken[r.name], "no mutant breaks the rule %q", r.name)
	}
	for _, m := range mutants {
		t.Run(m.name, func(t *testing.T) {
			r, ok := byName[m.rule]
			require.True(t, ok, "no rule %q", m.rule)
			c := signedDocument()
			m.edit(&c)
			require.NoError(t, c.validate(), "the mutant breaks a rule, not the configuration")
			require.NotEmpty(t, m.want, "say what the rule reports")
			assert.ErrorContains(t, r.check(t, c), m.want, "the rule %q", m.rule)
		})
	}
}

func TestConfig_ValidateRefusesWhatCannotRun(t *testing.T) {
	for name, edit := range map[string]func(c *Config){
		"an unknown use":              func(c *Config) { c.Use = "no-such-use" },
		"no names":                    func(c *Config) { c.Names = nil },
		"a name of another use":       func(c *Config) { c.Names = []cryptoagility.Name{"AES-256-GCM"} },
		"no Make":                     func(c *Config) { c.Make = nil },
		"no Verify":                   func(c *Config) { c.Verify = nil },
		"no Choice and no reason":     func(c *Config) { c.Choice = nil },
		"a Choice that cannot choose": func(c *Config) { c.Choice = &Choice{} },
		"a suite with no second suite": func(c *Config) {
			*c = keyReleaseWrap()
			c.Other = ""
		},
		"a second name that is no suite": func(c *Config) {
			*c = keyReleaseWrap()
			c.Other = "DHKEM-P-384"
		},
		"a strength of a name it does not support": func(c *Config) {
			c.Strengths = map[cryptoagility.Name]int{ecdsa512: 128}
		},
		"a strength no key gives the name": func(c *Config) {
			c.Strengths = map[cryptoagility.Name]int{mldsa65: 256}
		},
		"a strength of a name it does not choose": func(c *Config) {
			c.Choice.Strengths = map[cryptoagility.Name]int{ecdsa512: 128}
		},
		"no strength at all":           func(c *Config) { c.Strengths = map[cryptoagility.Name]int{ecdsa256: 0} },
		"a second name of another use": func(c *Config) { c.Other = "AES-256-GCM" },
		"a second name that is supported": func(c *Config) {
			*c = keyReleaseWrap()
			c.Other = c.Names[0]
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := signedDocument()
			edit(&c)
			assert.Error(t, c.validate())
		})
	}
	assert.NoError(t, signedDocument().validate())
	assert.NoError(t, keyReleaseWrap().validate())
}

type (
	makeFunc   = func(testing.TB, Policies, cryptoagility.Name) (any, error)
	verifyFunc = func(testing.TB, Policies, cryptoagility.Name, any) error
	chooseFunc = func(testing.TB, Policies) (cryptoagility.Name, error)
)

func wrapMake(f func(makeFunc, testing.TB, Policies, cryptoagility.Name) (any, error)) func(*Config) {
	return func(c *Config) {
		next := c.Make
		c.Make = func(t testing.TB, p Policies, name cryptoagility.Name) (any, error) { return f(next, t, p, name) }
	}
}

func wrapVerify(f func(verifyFunc, testing.TB, Policies, cryptoagility.Name, any) error) func(*Config) {
	return func(c *Config) {
		next := c.Verify
		c.Verify = func(t testing.TB, p Policies, name cryptoagility.Name, product any) error {
			return f(next, t, p, name, product)
		}
	}
}

func wrapChoose(f func(chooseFunc, testing.TB, Policies) (cryptoagility.Name, error)) func(*Config) {
	return func(c *Config) {
		next := c.Choice.Choose
		c.Choice.Choose = func(t testing.TB, p Policies) (cryptoagility.Name, error) { return f(next, t, p) }
	}
}

// tenantFirst drops the operator policy when there is a tenant policy.
func tenantFirst(p Policies) Policies {
	if p.Tenant != nil {
		p.Operator = nil
	}
	return p
}

func noMinStrength(up *cryptoagility.UsePolicy) { up.MinStrength = 0 }

// overstateMinStrength takes a minimum above the weakest name's 128 bits for
// one no name meets.
func overstateMinStrength(up *cryptoagility.UsePolicy) {
	if up.MinStrength > 128 {
		up.MinStrength = cryptoagility.MaxPolicyBits
	}
}

func noRequiredClass(up *cryptoagility.UsePolicy) { up.RequiredClass = cryptoagility.ClassNone }

// edited applies edit to a copy of both policies.
func edited(p Policies, edit func(up *cryptoagility.UsePolicy)) Policies {
	for _, side := range []**cryptoagility.Policy{&p.Operator, &p.Tenant} {
		if *side == nil {
			continue
		}
		up := (*side).Uses[0]
		edit(&up)
		*side = &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
	}
	return p
}

// useOf is the use policy of one side, nil when it sets none.
func useOf(p *cryptoagility.Policy) *cryptoagility.UsePolicy {
	if p == nil {
		return nil
	}
	return &p.Uses[0]
}

// oneLimit drops the limit, which drop takes out of a use policy, from the
// operator's policy or the tenant's when both set it: the other's alone is
// then in force.
func oneLimit(p Policies, sets func(*cryptoagility.UsePolicy) bool, drop func(*cryptoagility.UsePolicy), fromOperator bool) Policies {
	operator, tenant := useOf(p.Operator), useOf(p.Tenant)
	if operator == nil || tenant == nil || !sets(operator) || !sets(tenant) {
		return p
	}
	if fromOperator {
		p.Operator = edited(Policies{Operator: p.Operator}, drop).Operator
	} else {
		p.Tenant = edited(Policies{Tenant: p.Tenant}, drop).Tenant
	}
	return p
}

func setsMinStrength(up *cryptoagility.UsePolicy) bool { return up.MinStrength > 0 }
func setsClass(up *cryptoagility.UsePolicy) bool {
	return up.RequiredClass != cryptoagility.ClassNone
}

func tenantMinStrength(p Policies) Policies {
	return oneLimit(p, setsMinStrength, noMinStrength, true)
}

func operatorMinStrength(p Policies) Policies {
	return oneLimit(p, setsMinStrength, noMinStrength, false)
}

func tenantClass(p Policies) Policies   { return oneLimit(p, setsClass, noRequiredClass, true) }
func operatorClass(p Policies) Policies { return oneLimit(p, setsClass, noRequiredClass, false) }

func withoutTenantRetirements(p Policies) Policies {
	p.Tenant = edited(Policies{Tenant: p.Tenant}, func(up *cryptoagility.UsePolicy) { up.Retired = nil }).Tenant
	return p
}

// retires reports whether the operator policy retires a name.
func retires(p Policies) bool {
	return p.Operator != nil && len(p.Operator.Uses[0].Retired) > 0
}

// withoutDates takes the last verification dates out of the operator policy.
func withoutDates(p Policies) Policies {
	if !retires(p) {
		return p
	}
	up := p.Operator.Uses[0]
	up.Retired = []cryptoagility.Retirement{{Name: up.Retired[0].Name}}
	p.Operator = &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
	return p
}
