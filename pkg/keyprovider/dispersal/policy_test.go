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

package dispersal

import (
	"crypto/elliptic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

const suiteP256AES128 = "DHKEM-P-256/HKDF-SHA-256/AES-128-GCM"

// suitePolicy is a policy whose suite use holds rule.
func suitePolicy(rule cryptoagility.UsePolicy) *cryptoagility.Policy {
	rule.Use = cryptoagility.UseKeyReleaseWrap
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{rule}}
}

func retiredSuite(until time.Time) *cryptoagility.Policy {
	return suitePolicy(cryptoagility.UsePolicy{
		Retired: []cryptoagility.Retirement{{Name: suiteP256, VerifyUntil: until}},
	})
}

// A suite outside either policy is refused before the manifest key is used.
func TestCryptoPolicy_New(t *testing.T) {
	allows := suitePolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{suiteP256}})
	refuses := suitePolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{suiteHybrid}})
	unreadable := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseLUKS2KDF, MinStrength: -1},
	}}
	notListed := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseLUKS2KDF, Allowed: []cryptoagility.Name{"pbkdf2"}},
	}}
	for _, tc := range []struct {
		name             string
		operator, tenant *cryptoagility.Policy
		want             error
	}{
		{name: "no policy"},
		{name: "use not listed", operator: notListed},
		{name: "allowed", operator: allows, tenant: allows},
		{name: "operator refuses", operator: refuses, want: cryptoagility.ErrNoAllowedAlgorithm},
		{name: "tenant refuses", operator: allows, tenant: refuses, want: cryptoagility.ErrNoAllowedAlgorithm},
		{name: "class required", operator: suitePolicy(cryptoagility.UsePolicy{RequiredClass: cryptoagility.ClassHybrid}), want: cryptoagility.ErrNoAllowedAlgorithm},
		{name: "retired, no grace", operator: retiredSuite(time.Time{}), want: cryptoagility.ErrAlgorithmRetired},
		{name: "retired, grace over", tenant: retiredSuite(time.Now().Add(-time.Minute)), want: cryptoagility.ErrAlgorithmRetired},
		{name: "unreadable operator policy", operator: unreadable, want: cryptoagility.ErrInvalidPolicy},
		{name: "unreadable tenant policy", tenant: unreadable, want: cryptoagility.ErrInvalidPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tb, attrs, pub := newTestBackend(t, elliptic.P256())
			mk, err := NewBackendManifestKey(t.Context(), tb, attrs, pub, measuredCustody(pub))
			require.NoError(t, err)
			// A refusal that reached the key would report errBroken.
			tb.fail.Store(tc.want != nil)
			p, err := New(t.Context(), Config{
				Suite: suiteP256, ManifestKey: mk,
				OperatorPolicy: tc.operator, TenantPolicy: tc.tenant,
			})
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				require.NotErrorIs(t, err, errBroken)
				require.Nil(t, p)
				return
			}
			require.NoError(t, err)
			wrapped, err := p.WrapObjectKey(objectIDTest, []byte("object key"))
			require.NoError(t, err)
			got, err := p.UnwrapObjectKey(t.Context(), objectIDTest, wrapped)
			require.NoError(t, err)
			require.Equal(t, []byte("object key"), got)
		})
	}
}

// A stored record of a retired suite opens inside the grace period and not
// after it, and the suite wraps nothing new in either.
func TestCryptoPolicy_StoredRecords(t *testing.T) {
	mk, _, _ := backendKey(t, elliptic.P256())
	before, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	key, err := before.WrapObjectKey(objectIDTest, []byte("object key"))
	require.NoError(t, err)
	seed, err := before.WrapBlockSeed(objectIDTest, 3, []byte("block seed"))
	require.NoError(t, err)

	policy := retiredSuite(time.Now().Add(time.Hour))
	p, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk, OperatorPolicy: policy})
	require.NoError(t, err, "a provider over a retired suite opens stored records")
	got, err := p.UnwrapObjectKey(t.Context(), objectIDTest, key)
	require.NoError(t, err)
	require.Equal(t, []byte("object key"), got)
	got, err = p.UnwrapBlockSeed(t.Context(), objectIDTest, 3, seed)
	require.NoError(t, err)
	require.Equal(t, []byte("block seed"), got)

	_, err = p.WrapObjectKey(objectIDTest, []byte("new key"))
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	_, err = p.WrapBlockSeed(objectIDTest, 4, []byte("new seed"))
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)

	// The grace period ends while the provider is open.
	policy.Uses[0].Retired[0].VerifyUntil = time.Now().Add(-time.Minute)
	_, err = p.UnwrapObjectKey(t.Context(), objectIDTest, key)
	require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
	_, err = p.UnwrapBlockSeed(t.Context(), objectIDTest, 3, seed)
	require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
}

// The policy judges the whole suite, its AEAD included, not only the KEM of
// the manifest key.
func TestCryptoPolicy_JudgesTheAEAD(t *testing.T) {
	mk, _, _ := backendKey(t, elliptic.P256())
	policy := suitePolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{suiteP256}})
	_, err := New(t.Context(), Config{Suite: suiteP256AES128, ManifestKey: mk, TenantPolicy: policy})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}
