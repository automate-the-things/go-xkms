// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package statekey

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/cryptoagility"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// fakePolicy answers the policy calls of a key service. Its zero value allows
// every state data key and stores no policy.
type fakePolicy struct {
	allowed     []string // nil allows every name Run offers
	discover    func() (*transport.AlgorithmsResponse, error)
	policies    map[string]*transport.CryptoPolicy // by scope
	policyErrs  map[string]error                   // by scope
	discoveries int
	policyReads int
}

func (p *fakePolicy) Algorithms(context.Context) (*transport.AlgorithmsResponse, error) {
	p.discoveries++
	if p.discover != nil {
		return p.discover()
	}
	allowed := p.allowed
	if allowed == nil {
		allowed = []string{"ChaCha20-Poly1305", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM"}
	}
	return allowedFor(string(cryptoagility.UseStateDataKey), allowed), nil
}

func (p *fakePolicy) CryptoPolicyGet(_ context.Context, req *transport.CryptoPolicyRequest) (*transport.CryptoPolicy, error) {
	p.policyReads++
	if err := p.policyErrs[req.Scope]; err != nil {
		return nil, err
	}
	if policy, ok := p.policies[req.Scope]; ok {
		return policy, nil
	}
	return &transport.CryptoPolicy{Scope: req.Scope}, nil
}

func allowedFor(use string, names []string) *transport.AlgorithmsResponse {
	return &transport.AlgorithmsResponse{Allowed: &transport.AllowedAlgorithms{
		Uses: []transport.AllowedUse{{Use: "secret", Allowed: []string{"AES-256-GCM"}}, {Use: use, Allowed: names}},
	}}
}

// policyOf is a stored policy with one entry, for state data keys unless use
// names another.
func policyOf(scope string, use transport.CryptoPolicyUse) *transport.CryptoPolicy {
	if use.Use == "" {
		use.Use = string(cryptoagility.UseStateDataKey)
	}
	return &transport.CryptoPolicy{Scope: scope, Revision: 1,
		Policy: &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{use}}}
}

// The names Run offers are those the policy vocabulary has for the use, in
// order of strength, so a policy can name each of them.
func TestDataKeysAreThePolicyNames(t *testing.T) {
	require.Len(t, dataKeysByStrength, len(dataKeySizes))
	for i, name := range dataKeysByStrength {
		require.Contains(t, dataKeySizes, name)
		_, err := cryptoagility.UseStateDataKey.KindOf(cryptoagility.Name(name))
		require.NoError(t, err)
		if i > 0 {
			assert.Less(t, dataKeySizes[name], dataKeySizes[dataKeysByStrength[i-1]])
		}
	}
}

func TestRun_PolicyPicksTheDataKey(t *testing.T) {
	for name, tc := range map[string]struct {
		allowed    []string
		configured string
		want       string // empty when refused
	}{
		"default":                       {[]string{"AES-128-GCM", "AES-256-GCM"}, "", "AES-256-GCM"},
		"default outside the policy":    {[]string{"AES-128-GCM", "AES-192-GCM"}, "", "AES-192-GCM"},
		"weakest alone":                 {[]string{"AES-128-GCM"}, "", "AES-128-GCM"},
		"configured":                    {[]string{"AES-128-GCM", "AES-256-GCM"}, "AES-128-GCM", "AES-128-GCM"},
		"configured outside the policy": {[]string{"AES-256-GCM"}, "AES-128-GCM", ""},
		"none for aes_gcm":              {[]string{"ChaCha20-Poly1305"}, "", ""},
		"nothing allowed":               {[]string{}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			svc := newFakeKeys(t, "state")
			svc.allowed = tc.allowed
			answer, written, err := call(t, svc, Config{KeyID: "state", DataKey: tc.configured}, "null")
			if tc.want == "" {
				require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
				headerOnly(t, written)
				assert.Zero(t, svc.gets+svc.encrypts+svc.decrypts, "the refusal comes before the key is used")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, answer.Meta.ExternalData.DataKey)
			assert.Len(t, answer.Keys.EncryptionKey, dataKeySizes[tc.want])
			assert.Zero(t, svc.policyReads, "a new data key needs no crypto_policy:get")
		})
	}
}

func TestRun_UnreadableDiscoveryRefused(t *testing.T) {
	cause := errors.New("connection refused")
	for name, tc := range map[string]struct {
		resp *transport.AlgorithmsResponse
		err  error
	}{
		"error":            {nil, cause},
		"empty response":   {nil, nil},
		"no allowed names": {&transport.AlgorithmsResponse{}, nil},
		"use not listed":   {allowedFor("another-use", []string{"AES-256-GCM"}), nil},
	} {
		t.Run(name, func(t *testing.T) {
			svc := newFakeKeys(t, "state")
			svc.discover = func() (*transport.AlgorithmsResponse, error) { return tc.resp, tc.err }
			_, written, err := call(t, svc, Config{KeyID: "state"}, "null")
			require.ErrorIs(t, err, ErrPolicyUnreadable)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			}
			headerOnly(t, written)
			assert.Zero(t, svc.encrypts)
		})
	}
}

// A stored data key whose algorithm is not allowed for a new one opens only
// when neither policy forbids it: a retired name until its date.
func TestRun_PolicyJudgesTheStoredName(t *testing.T) {
	retired := func(until time.Time) transport.CryptoPolicyUse {
		return transport.CryptoPolicyUse{Retired: []transport.CryptoPolicyRetirement{{Name: "AES-128-GCM", VerifyUntil: until}}}
	}
	later, earlier := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	denied := errors.New("permission denied: crypto_policy:get")
	only256 := transport.CryptoPolicyUse{Allowed: []string{"AES-256-GCM"}}
	badClass := retired(later)
	badClass.RequiredClass = "no-such-class"

	for name, tc := range map[string]struct {
		operator, tenant *transport.CryptoPolicy
		errs             map[string]error
		want             error // nil when the stored key opens
	}{
		"operator retired it, before the date":    {operator: policyOf("operator", retired(later))},
		"tenant retired it, before the date":      {tenant: policyOf("tenant", retired(later))},
		"operator retired it, after the date":     {operator: policyOf("operator", retired(earlier)), want: cryptoagility.ErrAlgorithmRetired},
		"tenant retired it, after the date":       {tenant: policyOf("tenant", retired(earlier)), want: cryptoagility.ErrAlgorithmRetired},
		"retired without a date":                  {tenant: policyOf("tenant", retired(time.Time{})), want: cryptoagility.ErrAlgorithmRetired},
		"operator allows another":                 {operator: policyOf("operator", only256), want: cryptoagility.ErrNoAllowedAlgorithm},
		"tenant allows another":                   {tenant: policyOf("tenant", only256), want: cryptoagility.ErrNoAllowedAlgorithm},
		"below the minimum strength":              {operator: policyOf("operator", transport.CryptoPolicyUse{MinStrength: 192}), want: cryptoagility.ErrNoAllowedAlgorithm},
		"operator retired it, tenant excludes it": {operator: policyOf("operator", retired(later)), tenant: policyOf("tenant", only256), want: cryptoagility.ErrNoAllowedAlgorithm},
		"operator policy denied":                  {errs: map[string]error{"operator": denied}, want: denied},
		"tenant policy denied":                    {operator: policyOf("operator", retired(later)), errs: map[string]error{"tenant": denied}, want: denied},
		"a policy of a class this build lacks":    {operator: policyOf("operator", badClass), want: ErrPolicyUnreadable},
		"a stored policy without its document":    {operator: &transport.CryptoPolicy{Scope: "operator", Revision: 3}, want: ErrPolicyUnreadable},
		"an entry of another use does not matter": {operator: policyOf("operator", retired(later)), tenant: policyOf("tenant", transport.CryptoPolicyUse{Use: "secret", Allowed: []string{"AES-256-GCM"}})},
	} {
		t.Run(name, func(t *testing.T) {
			svc := newFakeKeys(t, "state")
			first, _, err := call(t, svc, Config{KeyID: "state", DataKey: "AES-128-GCM"}, "null")
			require.NoError(t, err)

			svc.allowed = []string{"AES-256-GCM"}
			svc.policies = map[string]*transport.CryptoPolicy{}
			if tc.operator != nil {
				svc.policies["operator"] = tc.operator
			}
			if tc.tenant != nil {
				svc.policies["tenant"] = tc.tenant
			}
			svc.policyErrs = tc.errs
			svc.decrypts = 0

			second, written, err := call(t, svc, Config{KeyID: "state"}, metaInput(t, first.Meta.ExternalData))
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				if errors.Is(tc.want, denied) {
					require.ErrorIs(t, err, ErrPolicyUnreadable)
				}
				headerOnly(t, written)
				assert.Zero(t, svc.decrypts, "the refusal comes before the stored data key is unwrapped")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, first.Keys.EncryptionKey, second.Keys.DecryptionKey)
			assert.Equal(t, "AES-256-GCM", second.Meta.ExternalData.DataKey, "the next file moves to an allowed algorithm")
		})
	}
}

// Stored metadata of an allowed algorithm needs no policy read, so the caller
// needs no crypto_policy:get.
func TestRun_AllowedStoredNameReadsNoPolicy(t *testing.T) {
	svc := newFakeKeys(t, "state")
	first, _, err := call(t, svc, Config{KeyID: "state", DataKey: "AES-128-GCM"}, "null")
	require.NoError(t, err)
	svc.allowed = []string{"AES-128-GCM", "AES-256-GCM"}
	_, _, err = call(t, svc, Config{KeyID: "state"}, metaInput(t, first.Meta.ExternalData))
	require.NoError(t, err)
	assert.Zero(t, svc.policyReads)
}
