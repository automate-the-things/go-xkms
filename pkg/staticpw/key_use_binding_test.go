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

package staticpw

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
)

// rewriteKeyring changes the stored keyring of userID in tenantID as someone
// who can write to the store does.
func rewriteKeyring(t *testing.T, mgr *TenantPasswordStoreManager, tenantID, userID string, change func([]*vaultFactor)) {
	t.Helper()
	state, err := mgr.userState(t.Context(), tenantID, userID)
	require.NoError(t, err)
	keyring, read, err := mgr.keyring(t.Context(), state, userID)
	require.NoError(t, err)
	change(read.factors)
	require.NoError(t, keyring.save(t.Context(), read, read.factors))
}

func factorNamed(t *testing.T, factors []*vaultFactor, id string) *vaultFactor {
	t.Helper()
	f, err := managedFactor(factors, id)
	require.NoError(t, err)
	return f
}

// TestKeyUse_CountsOnlyForItsFactor proves a stored verdict that the server
// did not bind to the factor it stands with does not pass the rule.
func TestKeyUse_CountsOnlyForItsFactor(t *testing.T) {
	const otherTenant, otherUser = "tenant-b", "bob"
	for name, tc := range map[string]struct {
		change func(t *testing.T, f fixture)
		passes bool
	}{
		"untouched": {passes: true, change: func(*testing.T, fixture) {}},
		"a verdict made up": {change: func(t *testing.T, f fixture) {
			f.set(t, &keyUseRecord{
				Format: evidenceFormat(FactorPIV), NeedsPIN: true,
				RootFingerprint: truststore.Fingerprint(f.root.cert), VerifiedAt: time.Now(),
			})
		}},
		"the PIN added": {change: func(t *testing.T, f fixture) {
			use := *storedKeyUse(t, f.mgr, f.noPIN)
			use.NeedsPIN = true
			f.set(t, &use)
		}},
		"the root changed": {change: func(t *testing.T, f fixture) {
			next := newMaker(t)
			f.book.file(f.root.cert, next.cert)
			use := *storedKeyUse(t, f.mgr, f.target)
			use.RootFingerprint = truststore.Fingerprint(next.cert)
			f.set(t, &use)
		}},
		"the time changed": {change: func(t *testing.T, f fixture) {
			use := *storedKeyUse(t, f.mgr, f.target)
			use.VerifiedAt = use.VerifiedAt.Add(time.Hour)
			f.set(t, &use)
		}},
		"the verdict removed": {change: func(t *testing.T, f fixture) { f.set(t, nil) }},
		"copied from another factor": {change: func(t *testing.T, f fixture) {
			f.set(t, storedKeyUse(t, f.mgr, f.second))
		}},
		"copied from another user": {change: func(t *testing.T, f fixture) {
			f.set(t, f.enrolElsewhere(t, ruleTenant, otherUser))
		}},
		"copied from another tenant": {change: func(t *testing.T, f fixture) {
			f.set(t, f.enrolElsewhere(t, otherTenant, ruleUser))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newBindingFixture(t)
			f.book.set(ruleTenant, FactorRuleKeyWithPIN)
			tc.change(t, f)

			// The factor that opens the session.
			require.NoError(t, f.mgr.UnlockUser(t.Context(), ruleTenant, ruleUser, openWith(t, f.holder, f.info)))
			err := ruleStore(t, f.mgr, ruleTenant).Add(entry("first", false))
			if tc.passes {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrVaultFactorNotAllowed)
			}

			// A factor the user did not present: removing the only other one
			// that passes needs it to count.
			require.NoError(t, f.mgr.LockUser(ruleTenant, ruleUser))
			require.NoError(t, f.mgr.UnlockUser(t.Context(), ruleTenant, ruleUser, openWith(t, f.secondHolder, f.secondInfo)))
			err = f.mgr.RemoveFactor(t.Context(), ruleTenant, ruleUser, f.second)
			if tc.passes {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrVaultLastFactor)
			}
		})
	}
}

// fixture is alice's vault with three PIV factors: target and second need
// their PIN, noPIN does not. The rule is any, and no session is open.
type fixture struct {
	mgr                   *TenantPasswordStoreManager
	book                  *ruleBook
	root                  *maker
	holder, secondHolder  *keyHolder
	info, secondInfo      VaultFactorInfo
	cred                  VaultCredential
	target, second, noPIN string
}

func newBindingFixture(t *testing.T) fixture {
	t.Helper()
	mgr, book, root := ruleFixture(t)
	f := fixture{mgr: mgr, book: book, root: root}
	f.holder, f.cred = root.pinCard(t)
	f.info = enrollRule(t, mgr, ruleTenant, f.cred).Factor
	var cred VaultCredential
	f.secondHolder, cred = root.pinCard(t)
	f.secondInfo = enrollRule(t, mgr, ruleTenant, cred).Factor
	weak := newECHolder(t).enrollCred(t, FactorPIV)
	weak.Attestation = root.attest(t, weak.PublicKey, pivcert.PINPolicyNever)
	f.noPIN = enrollRule(t, mgr, ruleTenant, weak).Factor.ID
	f.target, f.second = f.info.ID, f.secondInfo.ID
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	return f
}

// set stores use as the verdict of the target factor.
func (f fixture) set(t *testing.T, use *keyUseRecord) {
	t.Helper()
	rewriteKeyring(t, f.mgr, ruleTenant, ruleUser, func(factors []*vaultFactor) {
		factorNamed(t, factors, f.target).KeyUse = use
	})
}

// enrolElsewhere enrols the target's own key for userID in tenantID and
// returns the verdict stored there.
func (f fixture) enrolElsewhere(t *testing.T, tenantID, userID string) *keyUseRecord {
	t.Helper()
	res, err := f.mgr.EnrollFactor(t.Context(), tenantID, userID, f.cred)
	require.NoError(t, err)
	var use *keyUseRecord
	rewriteKeyring(t, f.mgr, tenantID, userID, func(factors []*vaultFactor) {
		use = factorNamed(t, factors, res.Factor.ID).KeyUse
	})
	require.NotNil(t, use)
	return use
}

// TestKeyUse_TagNamesTenantUserAndFactor proves each of the three is part of
// what the tag authenticates, under one and the same DEK.
func TestKeyUse_TagNamesTenantUserAndFactor(t *testing.T) {
	dek := make([]byte, dekLength)
	dek[0] = 1
	keyringOf := func(tenantID, userID string) *vaultKeyring {
		k, err := newVaultKeyring(newMemoryDAOs(), tenantID, userID)
		require.NoError(t, err)
		return k
	}
	_, cred := newMaker(t).pinCard(t)
	home := keyringOf(ruleTenant, ruleUser)
	f, err := home.enroll(t.Context(), cred, &keyUseRecord{Format: evidenceFormat(FactorPIV), NeedsPIN: true, VerifiedAt: time.Now()}, dek)
	require.NoError(t, err)

	bound := func(k *vaultKeyring, change func(*vaultFactor)) bool {
		use := *f.KeyUse
		use.bound = false
		moved := *f
		moved.KeyUse = &use
		change(&moved)
		require.NoError(t, k.checkKeyUse([]*vaultFactor{&moved}, dek))
		return use.bound
	}
	same := func(*vaultFactor) {}
	assert.True(t, bound(home, same))
	assert.False(t, bound(keyringOf("tenant-b", ruleUser), same), "another tenant")
	assert.False(t, bound(keyringOf(ruleTenant, "bob"), same), "another user")
	assert.False(t, bound(home, func(f *vaultFactor) { f.ID = "0000000000000000" }), "another factor")
	assert.False(t, bound(home, func(f *vaultFactor) { f.KeyFingerprint = "other" }), "another key")
	assert.False(t, bound(home, func(f *vaultFactor) { f.KeyUse.Tag = nil }), "no tag")
}
